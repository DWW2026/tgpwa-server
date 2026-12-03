// SPDX-License-Identifier: AGPL-3.0-only
// Минимальный PWA-клиент: авторизация Telegram, список чатов, переписка.
// Без зависимостей и сборки: ES-модуль, DOM API, WebSocket.

import {
  buildCheckoutUrl,
  formatPrice,
  licenseSummary,
  normalizeBillingConfig,
  normalizeHistory,
} from './billing.js';
import {
  SETTINGS_KEY,
  exportSettings,
  filterChatsByFolder,
  markDeletedMessages,
  normalizeSettings,
  parseStoredSettings,
  quickRepliesFromText,
  quickRepliesToText,
  serializeSettings,
} from './settings.js';

const state = {
  ws: null,
  nextId: 1,
  pending: new Map(),
  reconnectDelay: 1000,
  authState: 'unknown',
  authMode: null,
  me: null,
  chats: new Map(),
  messages: new Map(),
  currentChatId: null,
  mediaReady: new Set(),
  mediaWaiters: new Map(),
  mediaRequested: new Set(),
  settings: normalizeSettings(null),
  folders: [],
  currentFolderId: null,
  session: null,
  billing: null,
  billingHistory: null,
  locked: false,
  lockMode: 'unlock',
  lockTimer: null,
};

const LOCK_HASH_KEY = 'tgpwa.lock.hash';
const LOCK_SALT_KEY = 'tgpwa.lock.salt';
const LOCK_CRED_KEY = 'tgpwa.lock.credential';
const LOCK_IDLE_MS = 5 * 60 * 1000;

const el = {};

function cacheElements() {
  const ids = [
    'auth-screen',
    'auth-form',
    'auth-hint',
    'auth-label',
    'auth-input',
    'auth-submit',
    'auth-error',
    'license-hint',
    'main-screen',
    'me-name',
    'conn-status',
    'push-btn',
    'lock-btn',
    'billing-btn',
    'billing-panel',
    'billing-status',
    'billing-detail',
    'billing-plans',
    'billing-provider',
    'billing-history',
    'billing-close',
    'settings-btn',
    'settings-panel',
    'settings-form',
    'set-mark-deleted',
    'set-stealth-read',
    'set-quick-replies',
    'settings-save',
    'settings-export',
    'settings-close',
    'folder-tabs',
    'quick-btn',
    'quick-menu',
    'read-btn',
    'lock-screen',
    'lock-form',
    'lock-title',
    'lock-input',
    'lock-submit',
    'lock-error',
    'lock-biometry',
    'offline-banner',
    'chat-list',
    'conversation',
    'chat-title',
    'message-list',
    'compose',
    'message-input',
    'back-btn',
    'toast',
  ];
  for (const id of ids) {
    el[id] = document.getElementById(id);
  }
}

function toast(text) {
  if (!el.toast) return;
  el.toast.textContent = text;
  el.toast.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => {
    el.toast.hidden = true;
  }, 3200);
}

function setConnection(status) {
  if (!el['conn-status']) return;
  el['conn-status'].textContent = status === 'online' ? 'online' : 'offline';
  el['conn-status'].classList.toggle('online', status === 'online');
  el['conn-status'].classList.toggle('offline', status !== 'online');
}

// --- WebSocket --------------------------------------------------------------

function wsUrl() {
  const scheme = window.location.protocol === 'https:' ? 'wss://' : 'ws://';
  return scheme + window.location.host + '/ws';
}

function connect() {
  setConnection('offline');
  let ws;
  try {
    ws = new WebSocket(wsUrl());
  } catch (err) {
    scheduleReconnect();
    return;
  }
  state.ws = ws;

  ws.addEventListener('open', () => {
    state.reconnectDelay = 1000;
    setConnection('online');
  });

  ws.addEventListener('message', (event) => {
    handleMessage(event.data);
  });

  ws.addEventListener('close', () => {
    setConnection('offline');
    for (const [, pending] of state.pending) {
      pending.reject(new Error('Соединение закрыто'));
    }
    state.pending.clear();
    scheduleReconnect();
  });

  ws.addEventListener('error', () => {
    setConnection('offline');
  });
}

function scheduleReconnect() {
  const delay = state.reconnectDelay;
  state.reconnectDelay = Math.min(state.reconnectDelay * 2, 30000);
  setTimeout(connect, delay);
}

function request(method, params) {
  return new Promise((resolve, reject) => {
    if (!state.ws || state.ws.readyState !== WebSocket.OPEN) {
      reject(new Error('Нет соединения с сервером'));
      return;
    }
    const id = state.nextId++;
    const timer = setTimeout(() => {
      if (state.pending.delete(id)) {
        reject(new Error('Таймаут запроса'));
      }
    }, 20000);
    state.pending.set(id, {
      resolve: (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      reject: (err) => {
        clearTimeout(timer);
        reject(err);
      },
    });
    state.ws.send(JSON.stringify({ id, method, params: params || {} }));
  });
}

function handleMessage(raw) {
  let message;
  try {
    message = JSON.parse(raw);
  } catch (err) {
    return;
  }
  if (typeof message.id === 'number') {
    const pending = state.pending.get(message.id);
    if (!pending) return;
    state.pending.delete(message.id);
    if (message.ok) {
      pending.resolve(message.result);
    } else {
      pending.reject(new Error(describeError(message.error)));
    }
    return;
  }
  if (typeof message.event === 'string') {
    handleEvent(message.event, message.data || {});
    return;
  }
  if (message.ok === false && message.error) {
    // Ошибка без id (например, 503 tdlib_not_ready до вызова TDLib).
    const text = describeError(message.error);
    showAuthError(text);
    toast(text);
  }
}

function describeError(error) {
  const code = error && error.message ? error.message : 'Ошибка';
  if (code === 'tdlib_not_ready') {
    return 'Telegram-транспорт на сервере ещё не подключён';
  }
  if (code === 'invalid_state') {
    return 'Действие недоступно в текущем состоянии авторизации';
  }
  if (code === 'rate_limited') {
    return 'Слишком много попыток, повторите позже';
  }
  return code;
}

function handleEvent(event, data) {
  switch (event) {
    case 'ready':
      request('getAuthorizationState')
        .then((res) => applyAuthState(res))
        .catch((err) => showAuthError(err.message));
      break;
    case 'authState':
      applyAuthState(data);
      break;
    case 'updateNewMessage':
      onNewMessage(data);
      break;
    case 'updateMessageContent':
      onMessageContent(data);
      break;
    case 'updateDeleteMessages':
      onDeleteMessages(data);
      break;
    case 'updateChatLastMessage':
      onChatLastMessage(data);
      break;
    case 'updateChatReadInbox':
      onChatReadInbox(data);
      break;
    case 'updateFile':
      onUpdateFile(data);
      break;
    case 'licenseState':
      showLicense(data);
      break;
    default:
      break;
  }
}

// --- Авторизация ------------------------------------------------------------

function showAuthScreen() {
  el['auth-screen'].hidden = false;
  el['main-screen'].hidden = true;
}

function showMainScreen() {
  el['auth-screen'].hidden = true;
  el['main-screen'].hidden = false;
}

function showAuthError(text) {
  if (el['auth-error']) {
    el['auth-error'].textContent = text || '';
  }
}

function setAuthForm(mode, hint, label, type, placeholder, buttonText) {
  state.authMode = mode;
  el['auth-hint'].textContent = hint;
  if (mode === null) {
    el['auth-label'].hidden = true;
    el['auth-input'].hidden = true;
    el['auth-submit'].hidden = true;
    return;
  }
  el['auth-label'].hidden = false;
  el['auth-label'].textContent = label;
  el['auth-input'].hidden = false;
  el['auth-input'].type = type;
  el['auth-input'].placeholder = placeholder || '';
  el['auth-input'].value = '';
  el['auth-input'].autocomplete = mode === 'code' ? 'one-time-code' : 'off';
  el['auth-submit'].hidden = false;
  el['auth-submit'].textContent = buttonText || 'Продолжить';
  el['auth-submit'].disabled = false;
  showAuthError('');
  el['auth-input'].focus();
}

function applyAuthState(data) {
  const type = data && data['@type'] ? data['@type'] : 'unknown';
  state.authState = type;
  showAuthScreen();

  if (type === 'authorizationStateReady') {
    showMainScreen();
    loadMe();
    loadChats()
      .then(() => loadFolders())
      .catch((err) => toast(err.message));
    setupPushUi().catch(() => {});
    updateReadButton();
    return;
  }

  if (type === 'authorizationStateWaitPhoneNumber') {
    setAuthForm('phone', 'Введите номер телефона Telegram', 'Номер телефона', 'tel', '+7 900 000-00-00');
    return;
  }

  if (type === 'authorizationStateWaitCode') {
    const phone = data.code_info && data.code_info.phone_number ? data.code_info.phone_number : '';
    setAuthForm(
      'code',
      phone ? `Код из Telegram для ${phone}` : 'Введите код из Telegram',
      'Код',
      'text',
      '12345',
    );
    return;
  }

  if (type === 'authorizationStateWaitPassword') {
    setAuthForm(
      'password',
      'Введите пароль двухфакторной аутентификации',
      'Пароль',
      'password',
      '',
    );
    return;
  }

  if (type === 'authorizationStateWaitRegistration') {
    setAuthForm(null, 'Регистрация нового аккаунта в этой сборке не поддерживается', '', '', '', '');
    return;
  }

  if (type === 'authorizationStateWaitOtherDeviceConfirmation') {
    setAuthForm(null, 'Подтвердите вход в приложении Telegram на другом устройстве', '', '', '', '');
    return;
  }

  if (type === 'authorizationStateWaitTdlibParameters') {
    setAuthForm(null, 'Инициализация TDLib…', '', '', '', '');
    return;
  }

  if (type === 'authorizationStateClosed' || type === 'authorizationStateLoggingOut') {
    setAuthForm(null, 'Сессия Telegram закрыта', '', '', '', '');
    return;
  }

  setAuthForm(null, 'Состояние авторизации: ' + type, '', '', '', '');
}

async function submitAuth(event) {
  event.preventDefault();
  if (!state.authMode) return;
  const value = el['auth-input'].value.trim();
  if (!value) {
    showAuthError('Введите значение');
    return;
  }
  el['auth-submit'].disabled = true;
  showAuthError('');
  try {
    if (state.authMode === 'phone') {
      await request('setAuthenticationPhoneNumber', {
        phone_number: value,
        settings: {
          '@type': 'phoneNumberAuthenticationSettings',
          allow_flash_call: false,
          is_current_phone_number: true,
          allow_sms_retriever_api: false,
        },
      });
    } else if (state.authMode === 'code') {
      await request('checkAuthenticationCode', { code: value });
    } else if (state.authMode === 'password') {
      await request('checkAuthenticationPassword', { password: value });
    }
  } catch (err) {
    showAuthError(err.message);
    el['auth-submit'].disabled = false;
  }
}

// --- Чаты -------------------------------------------------------------------

async function loadMe() {
  try {
    const me = await request('getMe');
    state.me = me;
    if (el['me-name']) {
      el['me-name'].textContent = [me.first_name, me.last_name].filter(Boolean).join(' ') || 'Telegram';
    }
  } catch (err) {
    // имя не критично
  }
}

async function loadChats() {
  const res = await request('getChats', { limit: 100 });
  const ids = Array.isArray(res && res.chat_ids) ? res.chat_ids : [];
  const chats = await Promise.all(
    ids.map((id) => request('getChat', { chat_id: id }).catch(() => null)),
  );
  state.chats.clear();
  for (const chat of chats) {
    if (chat && typeof chat.id === 'number') {
      state.chats.set(chat.id, chat);
    }
  }
  renderChats();
}

function loadSettings() {
  state.settings = parseStoredSettings(lockStorageGet(SETTINGS_KEY));
}

function saveSettings(settings) {
  state.settings = normalizeSettings(settings);
  lockStorageSet(SETTINGS_KEY, serializeSettings(state.settings));
}

function folderTitle(folder) {
  const title = folder && folder.title;
  if (typeof title === 'string') return title;
  if (title && title.text && typeof title.text.text === 'string') return title.text.text;
  if (title && typeof title.text === 'string') return title.text;
  return 'Папка';
}

function activeFolder() {
  if (state.currentFolderId === null) return null;
  return state.folders.find((folder) => folder.id === state.currentFolderId) || null;
}

async function loadFolders() {
  const nav = el['folder-tabs'];
  if (!nav) return;
  try {
    const res = await request('getChatFolders', {});
    const folders = Array.isArray(res && res.folders) ? res.folders : [];
    state.folders = await Promise.all(
      folders.map(async (folder) => {
        const info = { id: folder.id, title: folderTitle(folder), chat_ids: null };
        try {
          const detail = await request('getChatFolder', { chat_folder_id: folder.id });
          if (detail && Array.isArray(detail.included_chat_ids)) {
            info.chat_ids = detail.included_chat_ids;
          }
        } catch (err) {
          // Папка без явного списка чатов не должна скрывать весь список.
          info.chat_ids = null;
        }
        return info;
      }),
    );
    if (state.currentFolderId !== null && !activeFolder()) {
      state.currentFolderId = null;
    }
  } catch (err) {
    state.folders = [];
    state.currentFolderId = null;
  }
  renderFolderTabs();
  renderChats();
}

function renderFolderTabs() {
  const nav = el['folder-tabs'];
  if (!nav) return;
  if (state.folders.length === 0) {
    nav.hidden = true;
    nav.replaceChildren();
    return;
  }
  nav.hidden = false;
  const tabs = [{ id: null, title: 'Все' }].concat(state.folders);
  nav.replaceChildren(
    ...tabs.map((folder) => {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'folder-tab' + (state.currentFolderId === folder.id ? ' active' : '');
      btn.textContent = folder.title || 'Папка';
      btn.addEventListener('click', () => {
        state.currentFolderId = folder.id;
        renderFolderTabs();
        renderChats();
      });
      return btn;
    }),
  );
}

function contentText(content) {
  if (!content || typeof content !== 'object') return '';
  switch (content['@type']) {
    case 'messageText':
      return content.text && typeof content.text.text === 'string' ? content.text.text : '';
    case 'messagePhoto':
      return '🖼 Фото';
    case 'messageVideo':
      return '🎬 Видео';
    case 'messageVoiceNote':
      return '🎤 Голосовое';
    case 'messageDocument':
      return '📎 Файл';
    case 'messageSticker':
      return '🙂 Стикер';
    case 'messageAnimation':
      return '🎞 GIF';
    case 'messagePoll':
      return '📊 Опрос';
    case 'messageCall':
      return '📞 Звонок';
    default:
      return content['@type'] ? '[' + content['@type'] + ']' : '';
  }
}

function urlBase64ToUint8Array(base64String) {
  const padding = '='.repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replace(/-/g, '+').replace(/_/g, '/');
  const raw = atob(base64);
  const output = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) output[i] = raw.charCodeAt(i);
  return output;
}

function bytesToBase64Url(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function pushButtonState(enabled) {
  const btn = el['push-btn'];
  if (!btn) return;
  btn.textContent = enabled ? '🔔' : '🔕';
  btn.title = enabled ? 'Уведомления включены' : 'Включить уведомления';
}

function subscriptionKeyMatches(subscription, key) {
  const raw = subscription && subscription.options && subscription.options.applicationServerKey;
  return raw ? bytesToBase64Url(new Uint8Array(raw)) === key : false;
}

async function setupPushUi() {
  const btn = el['push-btn'];
  if (!btn) return;
  if (!('serviceWorker' in navigator) || !('PushManager' in window) || !('Notification' in window)) {
    return;
  }
  btn.hidden = false;
  try {
    const res = await fetch('/api/push/vapid');
    if (!res.ok) {
      btn.hidden = true;
      return;
    }
    const data = await res.json();
    const key = data && data.key ? data.key : '';
    if (!key) {
      btn.hidden = true;
      return;
    }
    state.pushKey = key;
    const registration = await navigator.serviceWorker.ready;
    let subscription = await registration.pushManager.getSubscription();
    if (subscription && subscriptionKeyMatches(subscription, key)) {
      pushButtonState(true);
      return;
    }
    if (subscription) {
      await subscription.unsubscribe().catch(() => {});
    }
    pushButtonState(false);
    btn.onclick = () => {
      enablePush().catch(() => toast('Не удалось включить уведомления'));
    };
  } catch (err) {
    btn.hidden = true;
  }
}

async function enablePush() {
  if (!('Notification' in window) || !('PushManager' in window)) return;
  const permission = await Notification.requestPermission();
  if (permission !== 'granted') {
    toast('Разрешение на уведомления не выдано');
    return;
  }
  let key = state.pushKey;
  if (!key) {
    const res = await fetch('/api/push/vapid');
    if (!res.ok) throw new Error('push disabled');
    const data = await res.json();
    key = data && data.key ? data.key : '';
  }
  if (!key) throw new Error('no vapid key');
  state.pushKey = key;
  const registration = await navigator.serviceWorker.ready;
  let subscription = await registration.pushManager.getSubscription();
  if (!subscription || !subscriptionKeyMatches(subscription, key)) {
    if (subscription) await subscription.unsubscribe().catch(() => {});
    subscription = await registration.pushManager.subscribe({
      userVisibleOnly: true,
      applicationServerKey: urlBase64ToUint8Array(key),
    });
  }
  const json = subscription.toJSON();
  const res = await fetch('/api/push/subscribe', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ endpoint: json.endpoint, keys: json.keys }),
  });
  if (!res.ok) throw new Error('subscribe failed');
  pushButtonState(true);
  toast('Уведомления включены');
}

function mediaInfo(content) {
  if (!content || typeof content !== 'object') return null;
  const caption = (item) =>
    item && item.caption && typeof item.caption.text === 'string' ? item.caption.text : '';
  switch (content['@type']) {
    case 'messagePhoto': {
      const sizes = content.photo && Array.isArray(content.photo.sizes) ? content.photo.sizes : [];
      const largest = sizes.length > 0 ? sizes[sizes.length - 1] : null;
      const fileId = largest && largest.photo && typeof largest.photo.id === 'number' ? largest.photo.id : null;
      return fileId === null ? null : { kind: 'photo', fileId, caption: caption(content) };
    }
    case 'messageSticker': {
      const fileId =
        content.sticker && content.sticker.sticker && typeof content.sticker.sticker.id === 'number'
          ? content.sticker.sticker.id
          : null;
      return fileId === null ? null : { kind: 'photo', fileId, caption: '' };
    }
    case 'messageVideo': {
      const fileId =
        content.video && content.video.video && typeof content.video.video.id === 'number'
          ? content.video.video.id
          : null;
      return fileId === null ? null : { kind: 'video', fileId, caption: caption(content) };
    }
    case 'messageAnimation': {
      const fileId =
        content.animation && content.animation.animation && typeof content.animation.animation.id === 'number'
          ? content.animation.animation.id
          : null;
      return fileId === null ? null : { kind: 'video', fileId, caption: caption(content) };
    }
    case 'messageVoiceNote': {
      const fileId =
        content.voice_note && content.voice_note.voice && typeof content.voice_note.voice.id === 'number'
          ? content.voice_note.voice.id
          : null;
      return fileId === null ? null : { kind: 'audio', fileId, caption: '' };
    }
    case 'messageAudio': {
      const fileId =
        content.audio && content.audio.audio && typeof content.audio.audio.id === 'number'
          ? content.audio.audio.id
          : null;
      const title = [content.audio && content.audio.performer, content.audio && content.audio.title]
        .filter(Boolean)
        .join(' — ');
      return fileId === null ? null : { kind: 'audio', fileId, caption: title };
    }
    case 'messageDocument': {
      const fileId =
        content.document &&
        content.document.document &&
        typeof content.document.document.id === 'number'
          ? content.document.document.id
          : null;
      const name = (content.document && content.document.file_name) || 'Файл';
      return fileId === null ? null : { kind: 'document', fileId, caption: name };
    }
    default:
      return null;
  }
}

function markFileReady(fileId) {
  if (!state.mediaReady.has(fileId)) {
    state.mediaReady.add(fileId);
  }
  const waiters = state.mediaWaiters.get(fileId);
  if (waiters) {
    state.mediaWaiters.delete(fileId);
    for (const callback of waiters) callback();
  }
}

function waitForFile(fileId, callback) {
  if (state.mediaReady.has(fileId)) {
    callback();
    return;
  }
  let waiters = state.mediaWaiters.get(fileId);
  if (!waiters) {
    waiters = new Set();
    state.mediaWaiters.set(fileId, waiters);
  }
  waiters.add(callback);
}

function ensureFile(fileId) {
  if (state.mediaRequested.has(fileId)) return;
  state.mediaRequested.add(fileId);
  request('downloadFile', { file_id: fileId, priority: 1, offset: 0, limit: 0, synchronous: false })
    .then((file) => {
      if (file && file.local && file.local.is_downloading_completed) {
        markFileReady(typeof file.id === 'number' ? file.id : fileId);
      }
    })
    .catch(() => {
      state.mediaRequested.delete(fileId);
    });
}

function onUpdateFile(data) {
  const file = data && data.file;
  if (!file || typeof file.id !== 'number') return;
  if (file.local && file.local.is_downloading_completed) {
    markFileReady(file.id);
  }
}

function attachMedia(node, fileId, url) {
  const apply = () => {
    if (node.isConnected && !node.getAttribute('src')) {
      node.setAttribute('src', url);
    }
  };
  waitForFile(fileId, apply);
  ensureFile(fileId);
}

function buildMedia(content) {
  const info = mediaInfo(content);
  if (!info) return null;
  const wrap = document.createElement('div');
  wrap.className = 'message-media';
  const url = '/media/' + info.fileId;
  let node;
  if (info.kind === 'photo') {
    node = document.createElement('img');
    node.alt = info.caption || 'Фото';
    node.loading = 'lazy';
    node.className = 'media-pending';
    attachMedia(node, info.fileId, url);
  } else if (info.kind === 'video') {
    node = document.createElement('video');
    node.controls = true;
    node.playsInline = true;
    node.preload = 'metadata';
    node.className = 'media-pending';
    attachMedia(node, info.fileId, url);
  } else if (info.kind === 'audio') {
    node = document.createElement('audio');
    node.controls = true;
    node.preload = 'metadata';
    attachMedia(node, info.fileId, url);
  } else {
    node = document.createElement('a');
    node.href = '/download/' + info.fileId;
    node.className = 'document-link';
    node.textContent = '⬇ ' + info.caption;
    node.setAttribute('download', '');
    node.addEventListener('click', (event) => {
      if (state.mediaReady.has(info.fileId)) return;
      event.preventDefault();
      ensureFile(info.fileId);
      waitForFile(info.fileId, () => {
        window.location.href = node.href;
      });
    });
    wrap.append(node);
    return wrap;
  }
  wrap.append(node);
  if (info.caption) {
    const caption = document.createElement('div');
    caption.className = 'media-caption';
    caption.textContent = info.caption;
    wrap.append(caption);
  }
  return wrap;
}

function formatTime(timestamp) {
  if (!timestamp) return '';
  const date = new Date(timestamp * 1000);
  return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

function renderChats() {
  if (!el['chat-list']) return;
  const chats = filterChatsByFolder(Array.from(state.chats.values()), activeFolder()).sort((a, b) => {
    const da = a.last_message && a.last_message.date ? a.last_message.date : 0;
    const db = b.last_message && b.last_message.date ? b.last_message.date : 0;
    return db - da;
  });
  const nodes = chats.map((chat) => {
    const li = document.createElement('li');
    li.className = 'chat-item';
    li.dataset.chatId = String(chat.id);
    if (chat.id === state.currentChatId) {
      li.classList.add('active');
    }
    li.addEventListener('click', () => {
      openChat(chat.id).catch((err) => toast(err.message));
    });

    const avatar = document.createElement('span');
    avatar.className = 'avatar';
    avatar.textContent = (chat.title || '?').trim().charAt(0) || '?';

    const meta = document.createElement('div');
    meta.className = 'chat-meta';
    const title = document.createElement('div');
    title.className = 'chat-title';
    title.textContent = chat.title || 'Без названия';
    const preview = document.createElement('div');
    preview.className = 'chat-preview';
    preview.textContent =
      chat.last_message && chat.last_message.deleted
        ? 'Сообщение удалено'
        : contentText(chat.last_message && chat.last_message.content);
    meta.append(title, preview);

    const side = document.createElement('div');
    side.className = 'chat-side';
    const time = document.createElement('span');
    time.textContent = formatTime(chat.last_message && chat.last_message.date);
    side.append(time);
    if (chat.unread_count > 0) {
      const unread = document.createElement('span');
      unread.className = 'unread';
      unread.textContent = String(chat.unread_count);
      side.append(unread);
    }

    li.append(avatar, meta, side);
    return li;
  });
  el['chat-list'].replaceChildren(...nodes);
}

async function openChat(chatId) {
  const chat = state.chats.get(chatId);
  state.currentChatId = chatId;
  if (el['main-screen']) el['main-screen'].classList.add('chat-open');
  if (el['chat-title']) el['chat-title'].textContent = chat ? chat.title : 'Чат';
  if (el['message-list']) el['message-list'].replaceChildren();
  renderChats();

  try {
    await request('openChat', { chat_id: chatId });
  } catch (err) {
    // не критично
  }

  const res = await request('getChatHistory', {
    chat_id: chatId,
    from_message_id: 0,
    offset: 0,
    limit: 50,
    only_local: false,
  });
  const messages = Array.isArray(res && res.messages) ? res.messages.slice().reverse() : [];
  state.messages.set(chatId, messages);
  renderMessages();
  if (!state.settings.stealthRead) {
    markRead(chatId, messages);
  }
  updateReadButton();
}

function renderMessages() {
  if (!el['message-list']) return;
  const chatId = state.currentChatId;
  const messages = chatId ? state.messages.get(chatId) || [] : [];
  if (messages.length === 0) {
    const empty = document.createElement('li');
    empty.className = 'muted';
    empty.textContent = 'Сообщений пока нет';
    el['message-list'].replaceChildren(empty);
    return;
  }
  const nodes = messages.map((message) => {
    const li = document.createElement('li');
    li.className =
      'message' + (message.is_outgoing ? ' out' : '') + (message.deleted ? ' message-deleted' : '');
    li.dataset.messageId = String(message.id);
    if (message.deleted) {
      const text = document.createElement('span');
      text.className = 'message-text';
      text.textContent = 'Сообщение удалено';
      li.append(text);
    } else {
      const media = buildMedia(message.content);
      if (media) {
        li.append(media);
      } else {
        const text = document.createElement('span');
        text.className = 'message-text';
        text.textContent = contentText(message.content);
        li.append(text);
      }
    }
    const time = document.createElement('span');
    time.className = 'message-time';
    time.textContent = formatTime(message.date);
    li.append(time);
    return li;
  });
  el['message-list'].replaceChildren(...nodes);
  el['message-list'].scrollTop = el['message-list'].scrollHeight;
}

function upsertMessage(message) {
  if (!message || typeof message.chat_id !== 'number') return;
  const list = state.messages.get(message.chat_id) || [];
  const index = list.findIndex((item) => item.id === message.id);
  if (index >= 0) {
    list[index] = message;
  } else {
    list.push(message);
  }
  list.sort((a, b) => (a.date || 0) - (b.date || 0));
  state.messages.set(message.chat_id, list);
  if (message.chat_id === state.currentChatId) {
    renderMessages();
  }
  const chat = state.chats.get(message.chat_id);
  if (chat) {
    chat.last_message = message;
    renderChats();
  }
}

function onNewMessage(data) {
  if (!data || !data.message) return;
  const message = data.message;
  upsertMessage(message);
  if (
    message.chat_id === state.currentChatId &&
    !state.settings.stealthRead &&
    document.visibilityState === 'visible'
  ) {
    markRead(message.chat_id, [message]).catch(() => {});
  }
  updateReadButton();
}

function onMessageContent(data) {
  if (!data || typeof data.chat_id !== 'number') return;
  const list = state.messages.get(data.chat_id);
  if (!list) return;
  const index = list.findIndex((item) => item.id === data.message_id);
  if (index >= 0) {
    list[index].content = data.new_content;
    if (data.chat_id === state.currentChatId) {
      renderMessages();
    }
  }
}

function onDeleteMessages(data) {
  if (!data || typeof data.chat_id !== 'number' || !Array.isArray(data.message_ids)) return;
  const removed = new Set(data.message_ids);
  const keep = state.settings.markDeleted;
  const list = state.messages.get(data.chat_id);
  if (list) {
    state.messages.set(data.chat_id, markDeletedMessages(list, data.message_ids, keep));
    if (data.chat_id === state.currentChatId) {
      renderMessages();
    }
  }
  const chat = state.chats.get(data.chat_id);
  if (chat && chat.last_message && removed.has(chat.last_message.id)) {
    chat.last_message = keep ? Object.assign({}, chat.last_message, { deleted: true }) : null;
    renderChats();
  }
  updateReadButton();
}

function onChatLastMessage(data) {
  if (!data || typeof data.chat_id !== 'number') return;
  const chat = state.chats.get(data.chat_id);
  if (!chat) return;
  chat.last_message = data.last_message;
  renderChats();
}

function onChatReadInbox(data) {
  if (!data || typeof data.chat_id !== 'number') return;
  const chat = state.chats.get(data.chat_id);
  if (!chat) return;
  chat.unread_count = data.unread_count;
  renderChats();
  updateReadButton();
}

function updateReadButton() {
  const btn = el['read-btn'];
  if (!btn) return;
  const chat = state.currentChatId !== null ? state.chats.get(state.currentChatId) : null;
  const unread = chat && typeof chat.unread_count === 'number' ? chat.unread_count : 0;
  btn.hidden = !state.settings.stealthRead || state.currentChatId === null || unread <= 0;
}

function markCurrentChatRead() {
  const chatId = state.currentChatId;
  if (chatId === null) return;
  const messages = state.messages.get(chatId) || [];
  markRead(chatId, messages)
    .then(() => {
      const chat = state.chats.get(chatId);
      if (chat) {
        chat.unread_count = 0;
        renderChats();
      }
      updateReadButton();
    })
    .catch((err) => toast(err.message));
}

async function markRead(chatId, messages) {
  if (!Array.isArray(messages) || messages.length === 0) return;
  const ids = messages.slice(-20).map((message) => message.id);
  try {
    await request('viewMessages', { chat_id: chatId, message_ids: ids, force_read: true });
  } catch (err) {
    // не критично
  }
}

async function sendMessage(event) {
  event.preventDefault();
  const chatId = state.currentChatId;
  const text = el['message-input'].value.trim();
  if (!chatId || !text) return;
  el['message-input'].value = '';
  el['message-input'].disabled = true;
  try {
    const message = await request('sendMessage', {
      chat_id: chatId,
      input_message_content: {
        '@type': 'inputMessageText',
        text: { '@type': 'formattedText', text },
        clear_draft: true,
      },
    });
    upsertMessage(message);
  } catch (err) {
    toast(err.message);
    el['message-input'].value = text;
  } finally {
    el['message-input'].disabled = false;
    el['message-input'].focus();
  }
}

// --- Настройки, папки и быстрые ответы --------------------------------------

function openSettings() {
  if (!el['settings-panel']) return;
  el['set-mark-deleted'].checked = state.settings.markDeleted;
  el['set-stealth-read'].checked = state.settings.stealthRead;
  el['set-quick-replies'].value = quickRepliesToText(state.settings.quickReplies);
  closeQuickMenu();
  el['settings-panel'].hidden = false;
}

function closeSettings() {
  if (el['settings-panel']) el['settings-panel'].hidden = true;
}

function submitSettings(event) {
  event.preventDefault();
  saveSettings({
    markDeleted: el['set-mark-deleted'].checked,
    stealthRead: el['set-stealth-read'].checked,
    quickReplies: quickRepliesFromText(el['set-quick-replies'].value),
  });
  closeSettings();
  renderMessages();
  renderQuickMenu();
  updateReadButton();
  toast('Настройки сохранены');
}

function downloadSettings() {
  const blob = new Blob([exportSettings(state.settings)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'tgpwa-settings.json';
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  toast('Настройки экспортированы');
}

function closeQuickMenu() {
  if (el['quick-menu']) el['quick-menu'].hidden = true;
  if (el['quick-btn']) el['quick-btn'].setAttribute('aria-expanded', 'false');
}

function renderQuickMenu() {
  const menu = el['quick-menu'];
  if (!menu) return;
  const items = state.settings.quickReplies.map((text) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'quick-item';
    btn.setAttribute('role', 'menuitem');
    btn.textContent = text;
    btn.addEventListener('click', () => {
      const input = el['message-input'];
      if (input) {
        const start = typeof input.selectionStart === 'number' ? input.selectionStart : input.value.length;
        const end = typeof input.selectionEnd === 'number' ? input.selectionEnd : start;
        input.value = input.value.slice(0, start) + text + input.value.slice(end);
        const caret = start + text.length;
        input.focus();
        input.setSelectionRange(caret, caret);
      }
      closeQuickMenu();
    });
    return btn;
  });
  if (items.length === 0) {
    const empty = document.createElement('p');
    empty.className = 'muted';
    empty.textContent = 'Добавьте быстрые ответы в настройках';
    menu.replaceChildren(empty);
    return;
  }
  menu.replaceChildren(...items);
}

function toggleQuickMenu() {
  const menu = el['quick-menu'];
  if (!menu) return;
  if (!menu.hidden) {
    closeQuickMenu();
    return;
  }
  renderQuickMenu();
  menu.hidden = false;
  if (el['quick-btn']) el['quick-btn'].setAttribute('aria-expanded', 'true');
}

// --- Прочее -----------------------------------------------------------------

function showLicense(data) {
  if (!el['license-hint'] || !data) return;
  const status = data.status || 'unknown';
  const until = data.grace_until || data.paid_until || '';
  el['license-hint'].textContent = until ? `Лицензия: ${status} до ${until}` : `Лицензия: ${status}`;
}

async function loadSessionInfo() {
  try {
    const response = await fetch('/api/session', { headers: { Accept: 'application/json' } });
    if (!response.ok) return;
    const session = await response.json();
    state.session = session;
    if (session.license && el['license-hint']) {
      if (!session.license.status || session.license.status === 'unknown') {
        el['license-hint'].textContent = 'Лицензия: не настроена';
      } else {
        showLicense(session.license);
      }
    }
    renderBilling();
  } catch (err) {
    // сервер может быть недоступен при офлайн-запуске
  }
}

function renderBilling() {
  if (!el['billing-panel'] || el['billing-panel'].hidden) return;
  const license = state.session && state.session.license ? state.session.license : null;
  const summary = licenseSummary(license);
  el['billing-status'].textContent = 'Статус лицензии: ' + summary.status;
  el['billing-detail'].textContent = summary.detail;

  const cfg = state.billing || normalizeBillingConfig(null);
  const instanceId =
    license && typeof license.instance_id === 'string' ? license.instance_id : '';
  const nodes = cfg.plans.map((plan) => {
    const row = document.createElement('div');
    row.className = 'billing-plan';
    const meta = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'billing-plan-title';
    title.textContent = plan.title;
    const price = document.createElement('div');
    price.className = 'billing-plan-price';
    price.textContent =
      plan.price > 0 ? formatPrice(plan.price, plan.currency) : 'цена у провайдера';
    meta.append(title, price);
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.textContent = 'Оплатить';
    btn.disabled = cfg.provider.url === '' || instanceId === '';
    btn.addEventListener('click', () => {
      const url = buildCheckoutUrl(cfg.provider.url, instanceId, plan.months);
      if (!url) {
        toast('Оплата не настроена');
        return;
      }
      window.open(url, '_blank', 'noopener,noreferrer');
    });
    row.append(meta, btn);
    return row;
  });
  if (nodes.length === 0) {
    const empty = document.createElement('p');
    empty.className = 'muted';
    empty.textContent = 'Тарифы не настроены в billing.json';
    nodes.push(empty);
  }
  if (cfg.provider.url === '') {
    const note = document.createElement('p');
    note.className = 'muted';
    note.textContent = 'Оплата не настроена: укажите provider.url в billing.json.';
    nodes.push(note);
  }
  el['billing-plans'].replaceChildren(...nodes);
  el['billing-provider'].textContent = cfg.provider.name
    ? 'Провайдер: ' + cfg.provider.name
    : '';

  const history = state.billingHistory || [];
  if (history.length === 0) {
    el['billing-history'].textContent =
      'История платежей пуста или недоступна без настроенного сервера лицензий.';
  } else {
    el['billing-history'].replaceChildren(
      ...history.map((item) => {
        const row = document.createElement('div');
        row.className = 'billing-history-item';
        const parts = [
          item.createdAt || '',
          item.months + ' мес.',
          formatPrice(item.amount, item.currency),
          item.status,
        ].filter(Boolean);
        row.textContent = parts.join(' · ');
        return row;
      }),
    );
  }
}

async function openBilling() {
  if (!el['billing-panel']) return;
  el['billing-panel'].hidden = false;
  el['billing-status'].textContent = 'Загрузка…';
  el['billing-detail'].textContent = '';
  el['billing-plans'].replaceChildren();
  el['billing-provider'].textContent = '';
  el['billing-history'].textContent = '';
  try {
    if (state.billing === null) {
      const res = await fetch('/billing.json', { headers: { Accept: 'application/json' } });
      state.billing = normalizeBillingConfig(res.ok ? await res.json() : null);
    }
    if (state.billingHistory === null) {
      const res = await fetch('/api/billing/history', { headers: { Accept: 'application/json' } });
      state.billingHistory = res.ok ? normalizeHistory(await res.json()) : [];
    }
    if (state.session === null) {
      await loadSessionInfo();
    }
    renderBilling();
  } catch (err) {
    el['billing-status'].textContent = 'Не удалось загрузить тарифы';
  }
}

function closeBilling() {
  if (el['billing-panel']) el['billing-panel'].hidden = true;
}

function registerServiceWorker() {
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('/sw.js').catch(() => {
      // кэш не критичен для работы
    });
  }
}

function lockStorageGet(key) {
  try {
    return localStorage.getItem(key);
  } catch (err) {
    return null;
  }
}

function lockStorageSet(key, value) {
  try {
    localStorage.setItem(key, value);
  } catch (err) {
    // localStorage может быть недоступен в приватном режиме
  }
}

function lockStorageRemove(key) {
  try {
    localStorage.removeItem(key);
  } catch (err) {
    // игнорируем
  }
}

function lockConfigured() {
  return Boolean(lockStorageGet(LOCK_HASH_KEY) && lockStorageGet(LOCK_SALT_KEY));
}

function randomHex(size) {
  const bytes = new Uint8Array(size);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function sha256Hex(text) {
  const data = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

function lockPinHash(pin, salt) {
  return sha256Hex(salt + ':' + pin);
}

function setLockError(text) {
  if (el['lock-error']) el['lock-error'].textContent = text || '';
}

function updateLockButton() {
  const btn = el['lock-btn'];
  if (!btn) return;
  const configured = lockConfigured();
  btn.textContent = configured ? '🔒' : '🔓';
  btn.title = configured ? 'Заблокировать' : 'Задать PIN блокировки';
}

function resetIdleTimer() {
  clearTimeout(state.lockTimer);
  if (!lockConfigured() || state.locked) return;
  state.lockTimer = setTimeout(() => {
    if (!state.locked && document.visibilityState === 'visible') {
      lockNow();
    }
  }, LOCK_IDLE_MS);
}

function showLock(mode) {
  if (!el['lock-screen']) return;
  state.lockMode = mode;
  state.locked = mode === 'unlock';
  document.body.classList.toggle('locked', state.locked);
  el['lock-screen'].hidden = false;
  el['lock-title'].textContent = mode === 'setup' ? 'Задайте PIN' : 'Введите PIN';
  el['lock-submit'].textContent = mode === 'setup' ? 'Сохранить' : 'Разблокировать';
  el['lock-input'].value = '';
  setLockError('');
  const hasCredential = Boolean(lockStorageGet(LOCK_CRED_KEY));
  el['lock-biometry'].hidden = mode === 'setup' || !webAuthnAvailable();
  el['lock-biometry'].disabled = !hasCredential;
  el['lock-input'].focus();
}

function hideLock() {
  if (!el['lock-screen']) return;
  el['lock-screen'].hidden = true;
  state.locked = false;
  document.body.classList.remove('locked');
  resetIdleTimer();
  updateLockButton();
}

function lockNow() {
  if (!lockConfigured()) return;
  showLock('unlock');
}

async function submitLock(event) {
  event.preventDefault();
  const pin = el['lock-input'].value.trim();
  if (!/^\d{4,8}$/.test(pin)) {
    setLockError('PIN должен содержать 4–8 цифр');
    return;
  }
  if (state.lockMode === 'setup') {
    const salt = randomHex(16);
    lockStorageSet(LOCK_SALT_KEY, salt);
    lockStorageSet(LOCK_HASH_KEY, await lockPinHash(pin, salt));
    lockStorageRemove(LOCK_CRED_KEY);
    hideLock();
    toast('PIN блокировки установлен');
    if (webAuthnAvailable()) {
      registerBiometry().catch(() => {});
    }
    return;
  }
  const salt = lockStorageGet(LOCK_SALT_KEY);
  const expected = lockStorageGet(LOCK_HASH_KEY);
  if (!salt || !expected) {
    setLockError('PIN не настроен');
    return;
  }
  const actual = await lockPinHash(pin, salt);
  if (actual === expected) {
    hideLock();
  } else {
    setLockError('Неверный PIN');
    el['lock-input'].value = '';
    el['lock-input'].focus();
  }
}

function webAuthnAvailable() {
  return Boolean(window.PublicKeyCredential && navigator.credentials);
}

async function registerBiometry() {
  if (!webAuthnAvailable()) return;
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const userId = crypto.getRandomValues(new Uint8Array(16));
  const credential = await navigator.credentials.create({
    publicKey: {
      challenge,
      rp: { name: 'TGPWA' },
      user: { id: userId, name: 'tgpwa', displayName: 'TGPWA' },
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },
        { type: 'public-key', alg: -257 },
      ],
      authenticatorSelection: { userVerification: 'required' },
      attestation: 'none',
      timeout: 60000,
    },
  });
  if (credential && credential.rawId) {
    lockStorageSet(LOCK_CRED_KEY, bytesToBase64Url(new Uint8Array(credential.rawId)));
    toast('Биометрия включена');
  }
}

async function unlockBiometry() {
  const credentialId = lockStorageGet(LOCK_CRED_KEY);
  if (!credentialId || !webAuthnAvailable()) return;
  try {
    const challenge = crypto.getRandomValues(new Uint8Array(32));
    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge,
        allowCredentials: [
          { type: 'public-key', id: urlBase64ToUint8Array(credentialId) },
        ],
        userVerification: 'required',
        timeout: 60000,
      },
    });
    if (assertion) {
      hideLock();
    } else {
      setLockError('Биометрия не подтверждена');
    }
  } catch (err) {
    setLockError('Не удалось войти по биометрии');
  }
}

function setupOfflineBanner() {
  const update = () => {
    if (el['offline-banner']) el['offline-banner'].hidden = navigator.onLine;
  };
  window.addEventListener('online', update);
  window.addEventListener('offline', update);
  update();
}

function init() {
  cacheElements();
  loadSettings();
  el['auth-form'].addEventListener('submit', submitAuth);
  el['compose'].addEventListener('submit', sendMessage);
  el['back-btn'].addEventListener('click', () => {
    el['main-screen'].classList.remove('chat-open');
    state.currentChatId = null;
    closeQuickMenu();
    renderChats();
    updateReadButton();
  });
  el['billing-btn'].addEventListener('click', () => {
    openBilling().catch(() => toast('Не удалось открыть экран оплаты'));
  });
  el['billing-close'].addEventListener('click', closeBilling);
  el['billing-panel'].addEventListener('click', (event) => {
    if (event.target === el['billing-panel']) closeBilling();
  });
  el['settings-btn'].addEventListener('click', openSettings);
  el['settings-close'].addEventListener('click', closeSettings);
  el['settings-form'].addEventListener('submit', submitSettings);
  el['settings-export'].addEventListener('click', downloadSettings);
  el['settings-panel'].addEventListener('click', (event) => {
    if (event.target === el['settings-panel']) closeSettings();
  });
  el['quick-btn'].addEventListener('click', toggleQuickMenu);
  el['read-btn'].addEventListener('click', markCurrentChatRead);
  document.addEventListener('click', (event) => {
    if (!el['quick-menu'] || el['quick-menu'].hidden) return;
    if (!el['compose'].contains(event.target)) closeQuickMenu();
  });
  el['lock-form'].addEventListener('submit', submitLock);
  el['lock-btn'].addEventListener('click', () => {
    if (lockConfigured()) {
      lockNow();
    } else {
      showLock('setup');
    }
  });
  el['lock-biometry'].addEventListener('click', () => {
    unlockBiometry().catch(() => setLockError('Не удалось войти по биометрии'));
  });
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden') {
      if (lockConfigured() && !state.locked) lockNow();
    } else {
      resetIdleTimer();
    }
  });
  for (const event of ['pointerdown', 'keydown', 'touchstart']) {
    document.addEventListener(event, resetIdleTimer, { passive: true });
  }
  updateLockButton();
  setupOfflineBanner();
  resetIdleTimer();
  registerServiceWorker();
  loadSessionInfo();
  connect();
}

document.addEventListener('DOMContentLoaded', init);

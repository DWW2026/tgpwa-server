// SPDX-License-Identifier: AGPL-3.0-only
// Настройки PWA Этапа 3: пометка удалённых, стелс-чтение, быстрые ответы.
// Чистые функции без DOM — используются app.js и тестами Node.

export const SETTINGS_KEY = 'tgpwa.settings';
export const SETTINGS_VERSION = 1;
export const MAX_QUICK_REPLIES = 20;
export const MAX_QUICK_REPLY_LEN = 512;

export const DEFAULT_SETTINGS = Object.freeze({
  markDeleted: true,
  stealthRead: false,
  quickReplies: [],
});

function clampText(value, limit) {
  if (typeof value !== 'string') return '';
  const trimmed = value.trim();
  return trimmed.length > limit ? trimmed.slice(0, limit) : trimmed;
}

export function normalizeSettings(raw) {
  const input = raw && typeof raw === 'object' ? raw : {};
  const source = Array.isArray(input.quickReplies) ? input.quickReplies : [];
  const quickReplies = [];
  const seen = new Set();
  for (const item of source) {
    const text = clampText(item, MAX_QUICK_REPLY_LEN);
    if (!text || seen.has(text)) continue;
    seen.add(text);
    quickReplies.push(text);
    if (quickReplies.length >= MAX_QUICK_REPLIES) break;
  }
  return {
    markDeleted: input.markDeleted !== false,
    stealthRead: input.stealthRead === true,
    quickReplies,
  };
}

export function parseStoredSettings(text) {
  if (typeof text !== 'string' || text === '') return normalizeSettings(null);
  try {
    return normalizeSettings(JSON.parse(text));
  } catch (err) {
    return normalizeSettings(null);
  }
}

export function serializeSettings(settings) {
  return JSON.stringify(normalizeSettings(settings));
}

export function quickRepliesFromText(text) {
  return normalizeSettings({ quickReplies: String(text || '').split('\n') }).quickReplies;
}

export function quickRepliesToText(list) {
  return normalizeSettings({ quickReplies: list }).quickReplies.join('\n');
}

export function exportSettings(settings, now) {
  const stamp = now instanceof Date ? now : new Date();
  return JSON.stringify(
    {
      app: 'tgpwa',
      version: SETTINGS_VERSION,
      exported_at: stamp.toISOString(),
      settings: normalizeSettings(settings),
    },
    null,
    2,
  );
}

// keep=true оставляет удалённые сообщения в списке с флагом deleted,
// keep=false удаляет их, как это делал клиент до Этапа 3.
export function markDeletedMessages(messages, messageIds, keep) {
  if (!Array.isArray(messages)) return [];
  const removed = new Set(Array.isArray(messageIds) ? messageIds : []);
  if (!keep) {
    return messages.filter((message) => !removed.has(message.id));
  }
  return messages.map((message) =>
    removed.has(message.id) ? Object.assign({}, message, { deleted: true }) : message,
  );
}

export function filterChatsByFolder(chats, folder) {
  const list = Array.isArray(chats) ? chats : [];
  if (!folder || !Array.isArray(folder.chat_ids)) return list;
  const allowed = new Set(folder.chat_ids);
  return list.filter((chat) => allowed.has(chat.id));
}

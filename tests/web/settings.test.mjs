// SPDX-License-Identifier: AGPL-3.0-only
// Тесты чистых функций настроек PWA Этапа 3 (Node 22, без зависимостей).
import assert from 'node:assert/strict';
import test from 'node:test';

import {
  DEFAULT_SETTINGS,
  MAX_QUICK_REPLIES,
  MAX_QUICK_REPLY_LEN,
  exportSettings,
  filterChatsByFolder,
  markDeletedMessages,
  normalizeSettings,
  parseStoredSettings,
  quickRepliesFromText,
  quickRepliesToText,
  serializeSettings,
} from '../../web/assets/settings.js';

test('normalizeSettings: значения по умолчанию', () => {
  assert.deepEqual(normalizeSettings(null), {
    markDeleted: true,
    stealthRead: false,
    quickReplies: [],
  });
  assert.deepEqual(normalizeSettings('мусор'), DEFAULT_SETTINGS);
});

test('normalizeSettings: приводит типы и чистит быстрые ответы', () => {
  const settings = normalizeSettings({
    markDeleted: false,
    stealthRead: 'yes',
    quickReplies: ['  Привет  ', '', 'Привет', 42, 'x'.repeat(MAX_QUICK_REPLY_LEN + 10)],
  });
  assert.equal(settings.markDeleted, false);
  assert.equal(settings.stealthRead, false);
  assert.deepEqual(settings.quickReplies, ['Привет', 'x'.repeat(MAX_QUICK_REPLY_LEN)]);
});

test('normalizeSettings: ограничивает количество быстрых ответов', () => {
  const source = Array.from({ length: MAX_QUICK_REPLIES + 5 }, (_, index) => `ответ ${index}`);
  assert.equal(normalizeSettings({ quickReplies: source }).quickReplies.length, MAX_QUICK_REPLIES);
});

test('parseStoredSettings: повреждённый JSON не ломает клиент', () => {
  assert.deepEqual(parseStoredSettings('{oops'), DEFAULT_SETTINGS);
  assert.deepEqual(parseStoredSettings(''), DEFAULT_SETTINGS);
  assert.equal(parseStoredSettings('{"markDeleted":false}').markDeleted, false);
});

test('serializeSettings: стабильный формат и нормализация', () => {
  const text = serializeSettings({ markDeleted: false, quickReplies: [' a ', 'a'] });
  assert.equal(text, '{"markDeleted":false,"stealthRead":false,"quickReplies":["a"]}');
});

test('быстрые ответы: текст ↔ список', () => {
  assert.deepEqual(quickRepliesFromText('один\n\n два \nодин'), ['один', 'два']);
  assert.equal(quickRepliesToText(['один', 'два']), 'один\nдва');
  assert.equal(quickRepliesToText(null), '');
});

test('exportSettings: версия и нормализованные настройки', () => {
  const payload = JSON.parse(exportSettings({ stealthRead: true }, new Date('2026-01-02T03:04:05Z')));
  assert.equal(payload.app, 'tgpwa');
  assert.equal(payload.version, 1);
  assert.equal(payload.exported_at, '2026-01-02T03:04:05.000Z');
  assert.deepEqual(payload.settings, {
    markDeleted: true,
    stealthRead: true,
    quickReplies: [],
  });
});

test('markDeletedMessages: удаление и пометка', () => {
  const messages = [
    { id: 1, content: 'a' },
    { id: 2, content: 'b' },
    { id: 3, content: 'c' },
  ];
  assert.deepEqual(
    markDeletedMessages(messages, [2], false).map((message) => message.id),
    [1, 3],
  );
  const marked = markDeletedMessages(messages, [2], true);
  assert.equal(marked.length, 3);
  assert.equal(marked[1].deleted, true);
  assert.equal(marked[0].deleted, undefined);
  assert.equal(messages[1].deleted, undefined, 'исходный массив не мутируется');
  assert.deepEqual(markDeletedMessages(null, [1], true), []);
});

test('filterChatsByFolder: папка и отсутствие фильтра', () => {
  const chats = [{ id: 1 }, { id: 2 }, { id: 3 }];
  assert.deepEqual(
    filterChatsByFolder(chats, { chat_ids: [1, 3] }).map((chat) => chat.id),
    [1, 3],
  );
  assert.deepEqual(filterChatsByFolder(chats, null), chats);
  assert.deepEqual(filterChatsByFolder(chats, {}), chats);
  assert.deepEqual(filterChatsByFolder(null, { chat_ids: [1] }), []);
});

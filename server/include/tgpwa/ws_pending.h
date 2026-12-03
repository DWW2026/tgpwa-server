/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_WS_PENDING_H
#define TGPWA_WS_PENDING_H

#include "tgpwa/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Таблица ожидающих ответов TDLib: id запроса клиента → WS-соединение.
 *
 * Запрос регистрируется до отправки в TDLib, ответ с тем же @extra уходит
 * только инициатору; события (без @extra) рассылаются всем. Записи старше TTL
 * удаляются, при переполнении вытесняется самая старая. Не потокобезопасна:
 * используется только из epoll-потока. */

typedef struct tg_ws_pending tg_ws_pending_t;

tg_ws_pending_t *tg_ws_pending_create(size_t capacity, uint64_t ttl_ms);
void tg_ws_pending_destroy(tg_ws_pending_t *pending);

/* Регистрирует/обновляет id. false — некорректные аргументы. */
bool tg_ws_pending_add(tg_ws_pending_t *pending, uint64_t id, void *conn, uint64_t now_ms);

/* Удаляет запись по id (например, при ошибке submit). */
bool tg_ws_pending_remove(tg_ws_pending_t *pending, uint64_t id);

/* Забирает соединение по id; просроченная запись удаляется и даёт NULL. */
void *tg_ws_pending_take(tg_ws_pending_t *pending, uint64_t id, uint64_t now_ms);

/* Удаляет все ожидания закрытого соединения. */
void tg_ws_pending_remove_conn(tg_ws_pending_t *pending, void *conn);

/* Удаляет просроченные записи, возвращает их число. */
size_t tg_ws_pending_purge(tg_ws_pending_t *pending, uint64_t now_ms);

size_t tg_ws_pending_count(const tg_ws_pending_t *pending);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_WS_PENDING_H */

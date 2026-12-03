/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_QUEUE_H
#define TGPWA_QUEUE_H

#include "tgpwa/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* MPSC-очередь сообщений фиксированной ёмкости с уведомлением через eventfd.
 *
 * Используется для связи потока TDLib (производитель) и сетевого epoll-потока
 * (потребитель): producer вызывает tg_mpq_push(), consumer держит
 * tg_mpq_event_fd() в epoll и вызывает tg_mpq_drain_event() + tg_mpq_pop().
 *
 * Владение: tg_mpq_push() копирует данные, tg_mpq_pop() передаёт владение
 * вызывающему — освобождать через free(). */

typedef struct tg_mpq tg_mpq_t;

tg_status_t tg_mpq_create(tg_mpq_t **out, size_t capacity, size_t max_item_size);
void tg_mpq_destroy(tg_mpq_t *q);

/* Дескриптор для epoll (EFD_NONBLOCK | EFD_CLOEXEC). */
int tg_mpq_event_fd(const tg_mpq_t *q);

/* Возвращает TG_ERR_AGAIN, если очередь заполнена (сообщение отброшено),
 * TG_ERR_TOOBIG, если len > max_item_size. */
tg_status_t tg_mpq_push(tg_mpq_t *q, const void *data, size_t len);

/* Не блокирует. При успехе *data нужно освободить free(), *len — размер. */
bool tg_mpq_pop(tg_mpq_t *q, void **data, size_t *len);

/* Сбрасывает счётчик eventfd, чтобы epoll не просыпался повторно. */
void tg_mpq_drain_event(tg_mpq_t *q);

size_t tg_mpq_count(const tg_mpq_t *q);
size_t tg_mpq_capacity(const tg_mpq_t *q);
uint64_t tg_mpq_dropped(const tg_mpq_t *q);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_QUEUE_H */

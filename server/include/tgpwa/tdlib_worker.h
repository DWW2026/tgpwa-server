/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_TDLIB_WORKER_H
#define TGPWA_TDLIB_WORKER_H

#include "tgpwa/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Поток TDLib: запросы из сетевого потока идут через MPSC-очередь, ответы и
 * события возвращаются в epoll через eventfd. Бэкенд абстрагирован, поэтому
 * модуль тестируется mock-реализацией без libtdjson. */

#define TG_TDLIB_ITEM_MAX (64u * 1024u)

typedef struct {
    void *user;
    /* Отправляет JSON в TDLib (td_json_client_send). */
    void (*send)(void *user, const char *json);
    /* Неблокирующий приём (td_json_client_receive с timeout 0). Возвращает
     * указатель, валидный до следующего вызова, или NULL. */
    const char *(*receive)(void *user, double timeout_sec);
} tg_tdlib_backend_t;

typedef struct {
    size_t in_capacity;  /* запросы network → TDLib (по умолчанию 64) */
    size_t out_capacity; /* ответы TDLib → network (по умолчанию 256) */
    size_t max_item;     /* по умолчанию TG_TDLIB_ITEM_MAX */
} tg_tdlib_worker_opts_t;

typedef struct tg_tdlib_worker tg_tdlib_worker_t;

tg_tdlib_worker_t *tg_tdlib_worker_create(const tg_tdlib_backend_t *backend,
                                          const tg_tdlib_worker_opts_t *opts);
tg_status_t tg_tdlib_worker_start(tg_tdlib_worker_t *worker);
void tg_tdlib_worker_stop(tg_tdlib_worker_t *worker);
void tg_tdlib_worker_destroy(tg_tdlib_worker_t *worker);

/* true, если бэкенд задан (иначе запросы принимать бессмысленно). */
bool tg_tdlib_worker_has_backend(const tg_tdlib_worker_t *worker);
bool tg_tdlib_worker_running(const tg_tdlib_worker_t *worker);

/* Копирует запрос в очередь. TG_ERR_STATE — воркер не запущен. */
tg_status_t tg_tdlib_submit(tg_tdlib_worker_t *worker, const char *json, size_t len);

/* eventfd для epoll: сигнализирует о новых ответах/событиях. */
int tg_tdlib_event_fd(const tg_tdlib_worker_t *worker);

/* Забирает один ответ; *out освобождает вызывающий (free). */
bool tg_tdlib_poll(tg_tdlib_worker_t *worker, char **out, size_t *len);

size_t tg_tdlib_dropped(const tg_tdlib_worker_t *worker);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_TDLIB_WORKER_H */

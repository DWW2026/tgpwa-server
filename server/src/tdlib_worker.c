/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/tdlib_worker.h"

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#include "tgpwa/log.h"
#include "tgpwa/queue.h"

#define TG_TDLIB_DEFAULT_IN 64u
#define TG_TDLIB_DEFAULT_OUT 256u
#define TG_TDLIB_POLL_MS 100

struct tg_tdlib_worker {
    tg_tdlib_backend_t backend;
    tg_mpq_t *in;
    tg_mpq_t *out;
    size_t max_item;
    pthread_t thread;
    atomic_bool running;
    atomic_bool stop;
    bool started;
};

static bool backend_ready(const tg_tdlib_backend_t *backend)
{
    return backend != NULL && backend->send != NULL && backend->receive != NULL;
}

tg_tdlib_worker_t *tg_tdlib_worker_create(const tg_tdlib_backend_t *backend,
                                          const tg_tdlib_worker_opts_t *opts)
{
    tg_tdlib_worker_t *worker = calloc(1, sizeof(*worker));
    if (worker == NULL) {
        return NULL;
    }
    if (backend != NULL) {
        worker->backend = *backend;
    }

    size_t in_capacity = TG_TDLIB_DEFAULT_IN;
    size_t out_capacity = TG_TDLIB_DEFAULT_OUT;
    size_t max_item = TG_TDLIB_ITEM_MAX;
    if (opts != NULL) {
        if (opts->in_capacity != 0) {
            in_capacity = opts->in_capacity;
        }
        if (opts->out_capacity != 0) {
            out_capacity = opts->out_capacity;
        }
        if (opts->max_item != 0) {
            max_item = opts->max_item;
        }
    }
    if (in_capacity == 0 || out_capacity == 0 || max_item == 0) {
        free(worker);
        return NULL;
    }
    worker->max_item = max_item;

    if (tg_mpq_create(&worker->in, in_capacity, max_item) != TG_OK) {
        free(worker);
        return NULL;
    }
    if (tg_mpq_create(&worker->out, out_capacity, max_item) != TG_OK) {
        tg_mpq_destroy(worker->in);
        free(worker);
        return NULL;
    }
    atomic_init(&worker->running, false);
    atomic_init(&worker->stop, false);
    return worker;
}

static void *worker_main(void *arg)
{
    tg_tdlib_worker_t *worker = arg;
    while (!atomic_load_explicit(&worker->stop, memory_order_acquire)) {
        struct pollfd pfd;
        memset(&pfd, 0, sizeof(pfd));
        pfd.fd = tg_mpq_event_fd(worker->in);
        pfd.events = POLLIN;
        const int ready = poll(&pfd, 1, TG_TDLIB_POLL_MS);
        if (ready < 0 && errno != EINTR) {
            TG_LOG_ERROR("tdlib worker: poll: %s", strerror(errno));
            break;
        }
        if (ready > 0) {
            tg_mpq_drain_event(worker->in);
        }

        /* Запросы network → TDLib. */
        void *item = NULL;
        size_t len = 0;
        while (tg_mpq_pop(worker->in, &item, &len)) {
            char *json = malloc(len + 1u);
            if (json != NULL) {
                memcpy(json, item, len);
                json[len] = '\0';
                worker->backend.send(worker->backend.user, json);
                free(json);
            }
            free(item);
            item = NULL;
            len = 0;
        }

        /* Ответы и события TDLib → network. */
        for (;;) {
            const char *msg = worker->backend.receive(worker->backend.user, 0.0);
            if (msg == NULL) {
                break;
            }
            const size_t msg_len = strlen(msg);
            if (msg_len == 0 || msg_len > worker->max_item) {
                continue;
            }
            if (tg_mpq_push(worker->out, msg, msg_len) != TG_OK) {
                TG_LOG_DEBUG("tdlib worker: выходная очередь переполнена, ответ отброшен");
            }
        }
    }
    return NULL;
}

tg_status_t tg_tdlib_worker_start(tg_tdlib_worker_t *worker)
{
    if (worker == NULL || !backend_ready(&worker->backend)) {
        return TG_ERR_STATE;
    }
    if (worker->started) {
        return TG_ERR_STATE;
    }
    atomic_store(&worker->stop, false);
    if (pthread_create(&worker->thread, NULL, worker_main, worker) != 0) {
        return TG_ERR_IO;
    }
    worker->started = true;
    atomic_store(&worker->running, true);
    return TG_OK;
}

void tg_tdlib_worker_stop(tg_tdlib_worker_t *worker)
{
    if (worker == NULL || !worker->started) {
        return;
    }
    atomic_store(&worker->stop, true);
    (void)pthread_join(worker->thread, NULL);
    worker->started = false;
    atomic_store(&worker->running, false);
}

void tg_tdlib_worker_destroy(tg_tdlib_worker_t *worker)
{
    if (worker == NULL) {
        return;
    }
    tg_tdlib_worker_stop(worker);
    tg_mpq_destroy(worker->in);
    tg_mpq_destroy(worker->out);
    free(worker);
}

bool tg_tdlib_worker_has_backend(const tg_tdlib_worker_t *worker)
{
    return worker != NULL && backend_ready(&worker->backend);
}

bool tg_tdlib_worker_running(const tg_tdlib_worker_t *worker)
{
    return worker != NULL && atomic_load_explicit(&worker->running, memory_order_acquire);
}

tg_status_t tg_tdlib_submit(tg_tdlib_worker_t *worker, const char *json, size_t len)
{
    if (worker == NULL || json == NULL || len == 0) {
        return TG_ERR_INVAL;
    }
    if (!tg_tdlib_worker_running(worker)) {
        return TG_ERR_STATE;
    }
    return tg_mpq_push(worker->in, json, len);
}

int tg_tdlib_event_fd(const tg_tdlib_worker_t *worker)
{
    if (worker == NULL) {
        return -1;
    }
    return tg_mpq_event_fd(worker->out);
}

bool tg_tdlib_poll(tg_tdlib_worker_t *worker, char **out, size_t *len)
{
    if (worker == NULL || out == NULL || len == NULL) {
        return false;
    }
    tg_mpq_drain_event(worker->out);
    void *data = NULL;
    size_t data_len = 0;
    if (!tg_mpq_pop(worker->out, &data, &data_len)) {
        return false;
    }
    *out = data;
    *len = data_len;
    return true;
}

size_t tg_tdlib_dropped(const tg_tdlib_worker_t *worker)
{
    if (worker == NULL) {
        return 0;
    }
    const uint64_t in_dropped = tg_mpq_dropped(worker->in);
    const uint64_t out_dropped = tg_mpq_dropped(worker->out);
    const uint64_t total = in_dropped + out_dropped;
    return (total > SIZE_MAX) ? SIZE_MAX : (size_t)total;
}

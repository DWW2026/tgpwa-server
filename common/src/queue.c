/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/queue.h"

#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

#include "tgpwa/log.h"

struct tg_mpq {
    pthread_mutex_t lock;
    void **slots;
    size_t *lens;
    size_t capacity;
    size_t head;
    size_t count;
    size_t max_item_size;
    int efd;
    uint64_t dropped;
};

tg_status_t tg_mpq_create(tg_mpq_t **out, size_t capacity, size_t max_item_size)
{
    if (out == NULL || capacity == 0 || max_item_size == 0) {
        return TG_ERR_INVAL;
    }

    tg_mpq_t *q = calloc(1, sizeof(*q));
    if (q == NULL) {
        return TG_ERR_NOMEM;
    }
    q->slots = calloc(capacity, sizeof(*q->slots));
    q->lens = calloc(capacity, sizeof(*q->lens));
    if (q->slots == NULL || q->lens == NULL) {
        free(q->slots);
        free(q->lens);
        free(q);
        return TG_ERR_NOMEM;
    }

    q->efd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (q->efd < 0) {
        TG_LOG_ERROR("eventfd: %s", strerror(errno));
        free(q->slots);
        free(q->lens);
        free(q);
        return TG_ERR_IO;
    }

    if (pthread_mutex_init(&q->lock, NULL) != 0) {
        (void)close(q->efd);
        free(q->slots);
        free(q->lens);
        free(q);
        return TG_ERR_IO;
    }

    q->capacity = capacity;
    q->max_item_size = max_item_size;
    *out = q;
    return TG_OK;
}

void tg_mpq_destroy(tg_mpq_t *q)
{
    if (q == NULL) {
        return;
    }

    pthread_mutex_lock(&q->lock);
    for (size_t i = 0; i < q->capacity; i++) {
        free(q->slots[i]);
        q->slots[i] = NULL;
    }
    pthread_mutex_unlock(&q->lock);

    pthread_mutex_destroy(&q->lock);
    if (q->efd >= 0) {
        (void)close(q->efd);
    }
    free(q->slots);
    free(q->lens);
    free(q);
}

int tg_mpq_event_fd(const tg_mpq_t *q)
{
    return (q != NULL) ? q->efd : -1;
}

tg_status_t tg_mpq_push(tg_mpq_t *q, const void *data, size_t len)
{
    if (q == NULL || (data == NULL && len != 0)) {
        return TG_ERR_INVAL;
    }
    if (len > q->max_item_size) {
        return TG_ERR_TOOBIG;
    }

    void *copy = NULL;
    if (len > 0) {
        copy = malloc(len);
        if (copy == NULL) {
            return TG_ERR_NOMEM;
        }
        memcpy(copy, data, len);
    }

    pthread_mutex_lock(&q->lock);
    if (q->count == q->capacity) {
        q->dropped++;
        pthread_mutex_unlock(&q->lock);
        free(copy);
        return TG_ERR_AGAIN;
    }
    const size_t tail = (q->head + q->count) % q->capacity;
    q->slots[tail] = copy;
    q->lens[tail] = len;
    q->count++;
    pthread_mutex_unlock(&q->lock);

    const uint64_t one = 1;
    ssize_t written;
    do {
        written = write(q->efd, &one, sizeof(one));
    } while (written < 0 && errno == EINTR);
    /* EAGAIN значит, что счётчик уже ненулевой — уведомление не потеряно. */
    return TG_OK;
}

bool tg_mpq_pop(tg_mpq_t *q, void **data, size_t *len)
{
    if (q == NULL || data == NULL || len == NULL) {
        return false;
    }

    pthread_mutex_lock(&q->lock);
    if (q->count == 0) {
        pthread_mutex_unlock(&q->lock);
        return false;
    }
    *data = q->slots[q->head];
    *len = q->lens[q->head];
    q->slots[q->head] = NULL;
    q->lens[q->head] = 0;
    q->head = (q->head + 1u) % q->capacity;
    q->count--;
    pthread_mutex_unlock(&q->lock);
    return true;
}

void tg_mpq_drain_event(tg_mpq_t *q)
{
    if (q == NULL) {
        return;
    }
    uint64_t value = 0;
    ssize_t got;
    do {
        got = read(q->efd, &value, sizeof(value));
    } while (got < 0 && errno == EINTR);
    /* EAGAIN — счётчик уже пуст, это нормально. */
}

size_t tg_mpq_count(const tg_mpq_t *q)
{
    if (q == NULL) {
        return 0;
    }
    tg_mpq_t *mq = (tg_mpq_t *)q;
    pthread_mutex_lock(&mq->lock);
    const size_t count = q->count;
    pthread_mutex_unlock(&mq->lock);
    return count;
}

size_t tg_mpq_capacity(const tg_mpq_t *q)
{
    return (q != NULL) ? q->capacity : 0;
}

uint64_t tg_mpq_dropped(const tg_mpq_t *q)
{
    if (q == NULL) {
        return 0;
    }
    tg_mpq_t *mq = (tg_mpq_t *)q;
    pthread_mutex_lock(&mq->lock);
    const uint64_t dropped = q->dropped;
    pthread_mutex_unlock(&mq->lock);
    return dropped;
}

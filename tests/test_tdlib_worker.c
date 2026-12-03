/* SPDX-License-Identifier: AGPL-3.0-only */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "tgpwa/tdlib_worker.h"

static int g_failures;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            g_failures++;                                                                          \
        }                                                                                          \
    } while (0)

#define MOCK_SLOTS 16
#define MOCK_LEN 256

typedef struct {
    pthread_mutex_t lock;
    char sent[MOCK_SLOTS][MOCK_LEN];
    size_t sent_count;
    char pending[MOCK_SLOTS][MOCK_LEN];
    size_t pending_count;
    size_t pending_head;
} mock_t;

static void mock_init(mock_t *mock)
{
    memset(mock, 0, sizeof(*mock));
    (void)pthread_mutex_init(&mock->lock, NULL);
}

static void mock_destroy(mock_t *mock)
{
    pthread_mutex_destroy(&mock->lock);
}

static void mock_send(void *user, const char *json)
{
    mock_t *mock = user;
    pthread_mutex_lock(&mock->lock);
    if (mock->sent_count < MOCK_SLOTS) {
        (void)snprintf(mock->sent[mock->sent_count], MOCK_LEN, "%s", json);
        mock->sent_count++;
    }
    pthread_mutex_unlock(&mock->lock);
}

static const char *mock_receive(void *user, double timeout_sec)
{
    (void)timeout_sec;
    mock_t *mock = user;
    static _Thread_local char buffer[MOCK_LEN];
    const char *result = NULL;
    pthread_mutex_lock(&mock->lock);
    if (mock->pending_head < mock->pending_count) {
        (void)snprintf(buffer, sizeof(buffer), "%s", mock->pending[mock->pending_head]);
        mock->pending_head++;
        result = buffer;
    }
    pthread_mutex_unlock(&mock->lock);
    return result;
}

static void mock_push_pending(mock_t *mock, const char *json)
{
    pthread_mutex_lock(&mock->lock);
    if (mock->pending_count < MOCK_SLOTS) {
        (void)snprintf(mock->pending[mock->pending_count], MOCK_LEN, "%s", json);
        mock->pending_count++;
    }
    pthread_mutex_unlock(&mock->lock);
}

static void sleep_ms(long ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    (void)nanosleep(&ts, NULL);
}

static bool wait_sent(mock_t *mock, size_t count)
{
    for (int i = 0; i < 300; i++) {
        pthread_mutex_lock(&mock->lock);
        const size_t got = mock->sent_count;
        pthread_mutex_unlock(&mock->lock);
        if (got >= count) {
            return true;
        }
        sleep_ms(10);
    }
    return false;
}

static void test_roundtrip(void)
{
    mock_t mock;
    mock_init(&mock);
    tg_tdlib_backend_t backend = { .user = &mock, .send = mock_send, .receive = mock_receive };
    tg_tdlib_worker_opts_t opts = { .in_capacity = 4, .out_capacity = 4, .max_item = 512 };
    tg_tdlib_worker_t *worker = tg_tdlib_worker_create(&backend, &opts);
    CHECK(worker != NULL);
    if (worker == NULL) {
        mock_destroy(&mock);
        return;
    }

    CHECK(tg_tdlib_worker_has_backend(worker));
    CHECK(!tg_tdlib_worker_running(worker));
    CHECK(tg_tdlib_event_fd(worker) >= 0);
    /* submit до запуска — отказ. */
    CHECK(tg_tdlib_submit(worker, "{\"a\":1}", 7) == TG_ERR_STATE);

    CHECK(tg_tdlib_worker_start(worker) == TG_OK);
    CHECK(tg_tdlib_worker_running(worker));
    CHECK(tg_tdlib_worker_start(worker) == TG_ERR_STATE);

    CHECK(tg_tdlib_submit(worker, "{\"a\":1}", 7) == TG_OK);
    CHECK(tg_tdlib_submit(worker, "{\"b\":2}", 7) == TG_OK);
    CHECK(wait_sent(&mock, 2));
    pthread_mutex_lock(&mock.lock);
    if (mock.sent_count >= 2) {
        CHECK(strcmp(mock.sent[0], "{\"a\":1}") == 0);
        CHECK(strcmp(mock.sent[1], "{\"b\":2}") == 0);
    } else {
        CHECK(mock.sent_count == 2);
    }
    pthread_mutex_unlock(&mock.lock);

    /* Ответы TDLib возвращаются через eventfd/очередь. */
    mock_push_pending(&mock, "{\"@type\":\"ok\",\"@extra\":\"1\"}");
    mock_push_pending(&mock, "{\"@type\":\"updateNewMessage\"}");
    char *out = NULL;
    size_t out_len = 0;
    bool got_first = false;
    bool got_second = false;
    for (int i = 0; i < 300 && !(got_first && got_second); i++) {
        if (!tg_tdlib_poll(worker, &out, &out_len)) {
            sleep_ms(10);
            continue;
        }
        if (out_len == strlen("{\"@type\":\"ok\",\"@extra\":\"1\"}") &&
            memcmp(out, "{\"@type\":\"ok\",\"@extra\":\"1\"}", out_len) == 0) {
            got_first = true;
        } else if (out_len == strlen("{\"@type\":\"updateNewMessage\"}") &&
                   memcmp(out, "{\"@type\":\"updateNewMessage\"}", out_len) == 0) {
            got_second = true;
        }
        free(out);
        out = NULL;
    }
    CHECK(got_first);
    CHECK(got_second);
    CHECK(!tg_tdlib_poll(worker, &out, &out_len));

    tg_tdlib_worker_stop(worker);
    CHECK(!tg_tdlib_worker_running(worker));
    tg_tdlib_worker_destroy(worker);
    mock_destroy(&mock);
}

static void test_dropped(void)
{
    mock_t mock;
    mock_init(&mock);
    tg_tdlib_backend_t backend = { .user = &mock, .send = mock_send, .receive = mock_receive };
    /* Выходная очередь на 1: из трёх ответов два обязаны быть отброшены. */
    tg_tdlib_worker_opts_t opts = { .in_capacity = 2, .out_capacity = 1, .max_item = 512 };
    tg_tdlib_worker_t *worker = tg_tdlib_worker_create(&backend, &opts);
    CHECK(worker != NULL);
    if (worker == NULL) {
        mock_destroy(&mock);
        return;
    }
    CHECK(tg_tdlib_worker_start(worker) == TG_OK);

    mock_push_pending(&mock, "{\"n\":1}");
    mock_push_pending(&mock, "{\"n\":2}");
    mock_push_pending(&mock, "{\"n\":3}");

    size_t dropped = 0;
    for (int i = 0; i < 300; i++) {
        dropped = tg_tdlib_dropped(worker);
        if (dropped >= 2) {
            break;
        }
        sleep_ms(10);
    }
    CHECK(dropped >= 2);

    char *out = NULL;
    size_t out_len = 0;
    CHECK(tg_tdlib_poll(worker, &out, &out_len));
    if (out != NULL) {
        free(out);
    }

    tg_tdlib_worker_destroy(worker);
    mock_destroy(&mock);
}

static void test_without_backend(void)
{
    tg_tdlib_worker_t *worker = tg_tdlib_worker_create(NULL, NULL);
    CHECK(worker != NULL);
    if (worker == NULL) {
        return;
    }
    CHECK(!tg_tdlib_worker_has_backend(worker));
    CHECK(tg_tdlib_worker_start(worker) == TG_ERR_STATE);
    CHECK(tg_tdlib_submit(worker, "{}", 2) == TG_ERR_STATE);
    tg_tdlib_worker_destroy(worker);

    /* NULL-аргументы не должны падать. */
    CHECK(!tg_tdlib_worker_has_backend(NULL));
    CHECK(!tg_tdlib_worker_running(NULL));
    CHECK(tg_tdlib_submit(NULL, "{}", 2) == TG_ERR_INVAL);
    CHECK(tg_tdlib_event_fd(NULL) == -1);
    CHECK(tg_tdlib_dropped(NULL) == 0);
    tg_tdlib_worker_stop(NULL);
    tg_tdlib_worker_destroy(NULL);
}

int main(void)
{
    test_roundtrip();
    test_dropped();
    test_without_backend();
    if (g_failures != 0) {
        (void)fprintf(stderr, "%d check(s) failed\n", g_failures);
        return EXIT_FAILURE;
    }
    (void)printf("tdlib_worker: ok\n");
    return EXIT_SUCCESS;
}

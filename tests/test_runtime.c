/* SPDX-License-Identifier: AGPL-3.0-only */
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tgpwa/log.h"
#include "tgpwa/queue.h"
#include "tgpwa/secure.h"
#include "tgpwa/timer.h"

static int g_failures;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            g_failures++;                                                                          \
        }                                                                                          \
    } while (0)

static void test_queue(void)
{
    tg_mpq_t *q = NULL;
    CHECK(tg_mpq_create(&q, 4, 1024) == TG_OK);
    CHECK(q != NULL);
    CHECK(tg_mpq_event_fd(q) >= 0);
    CHECK(tg_mpq_capacity(q) == 4);

    CHECK(tg_mpq_push(q, "one", 3) == TG_OK);
    CHECK(tg_mpq_push(q, "two", 3) == TG_OK);
    CHECK(tg_mpq_push(q, "three", 5) == TG_OK);
    CHECK(tg_mpq_count(q) == 3);

    void *data = NULL;
    size_t len = 0;
    CHECK(tg_mpq_pop(q, &data, &len));
    CHECK(len == 3 && memcmp(data, "one", 3) == 0);
    free(data);

    /* Порядок FIFO сохраняется. */
    CHECK(tg_mpq_pop(q, &data, &len));
    CHECK(len == 3 && memcmp(data, "two", 3) == 0);
    free(data);
    CHECK(tg_mpq_pop(q, &data, &len));
    CHECK(len == 5 && memcmp(data, "three", 5) == 0);
    free(data);
    CHECK(!tg_mpq_pop(q, &data, &len));

    /* Переполнение: сообщение отбрасывается, счётчик растёт. */
    CHECK(tg_mpq_push(q, "a", 1) == TG_OK);
    CHECK(tg_mpq_push(q, "b", 1) == TG_OK);
    CHECK(tg_mpq_push(q, "c", 1) == TG_OK);
    CHECK(tg_mpq_push(q, "d", 1) == TG_OK);
    CHECK(tg_mpq_push(q, "e", 1) == TG_ERR_AGAIN);
    CHECK(tg_mpq_dropped(q) == 1);
    CHECK(tg_mpq_count(q) == 4);

    /* Слишком большое сообщение не принимается. */
    CHECK(tg_mpq_push(q, "x", 2048) == TG_ERR_TOOBIG);

    while (tg_mpq_pop(q, &data, &len)) {
        free(data);
    }

    /* eventfd разряжается без ошибок и повторно. */
    tg_mpq_drain_event(q);
    tg_mpq_drain_event(q);

    tg_mpq_destroy(q);
    CHECK(tg_mpq_create(NULL, 1, 1) == TG_ERR_INVAL);
}

static void test_secure(void)
{
    CHECK(tg_harden_process() == TG_OK);

    const size_t len = 4096;
    uint8_t *secret = tg_secure_alloc(len);
    if (secret == NULL) {
        /* В контейнере без CAP_IPC_LOCK mlock может быть запрещён:
         * фиксируем это как известное ограничение окружения, а не как баг. */
        (void)fprintf(stderr, "note: mlock недоступен в этом окружении\n");
        return;
    }
    memset(secret, 0xAB, len);
    CHECK(secret[0] == 0xAB && secret[len - 1] == 0xAB);

    /* Повторный mlock уже залоченного региона должен быть успешным. */
    CHECK(tg_mlock_region(secret, len) == TG_OK);
    CHECK(tg_munlock_region(secret, len) == TG_OK);

    tg_secure_free(secret, len);
    CHECK(tg_mlock_region(NULL, 10) == TG_ERR_INVAL);
}

static void test_timer(void)
{
    const int fd = tg_timerfd_create();
    CHECK(fd >= 0);
    if (fd < 0) {
        return;
    }

    CHECK(tg_timerfd_arm(fd, 10) == TG_OK);

    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    const int ready = poll(&pfd, 1, 2000);
    CHECK(ready == 1);
    CHECK((pfd.revents & POLLIN) != 0);

    tg_timerfd_drain(fd);
    CHECK(tg_timerfd_disarm(fd) == TG_OK);
    CHECK(tg_timerfd_arm_periodic(fd, 0) == TG_ERR_INVAL);
}

int main(void)
{
    tg_log_set_level(TG_LOG_LEVEL_ERROR);

    test_queue();
    test_secure();
    test_timer();

    if (g_failures != 0) {
        (void)fprintf(stderr, "%d failure(s)\n", g_failures);
        return EXIT_FAILURE;
    }
    (void)printf("all runtime tests passed\n");
    return EXIT_SUCCESS;
}

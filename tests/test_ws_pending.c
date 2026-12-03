/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdio.h>
#include <stdlib.h>

#include "tgpwa/ws_pending.h"

static int g_failures;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            g_failures++;                                                                          \
        }                                                                                          \
    } while (0)

static void test_basic(void)
{
    int conn_a = 1;
    tg_ws_pending_t *pending = tg_ws_pending_create(4, 1000);
    CHECK(pending != NULL);
    if (pending == NULL) {
        return;
    }
    CHECK(tg_ws_pending_count(pending) == 0);
    CHECK(tg_ws_pending_add(pending, 10, &conn_a, 0));
    CHECK(tg_ws_pending_count(pending) == 1);
    CHECK(tg_ws_pending_take(pending, 10, 500) == &conn_a);
    CHECK(tg_ws_pending_count(pending) == 0);
    CHECK(tg_ws_pending_take(pending, 10, 500) == NULL);
    CHECK(tg_ws_pending_remove(pending, 10) == false);

    /* Повторная регистрация обновляет соединение и срок. */
    int conn_b = 2;
    CHECK(tg_ws_pending_add(pending, 11, &conn_a, 0));
    CHECK(tg_ws_pending_add(pending, 11, &conn_b, 100));
    CHECK(tg_ws_pending_count(pending) == 1);
    CHECK(tg_ws_pending_take(pending, 11, 500) == &conn_b);

    tg_ws_pending_destroy(pending);
}

static void test_expiry(void)
{
    int conn = 1;
    tg_ws_pending_t *pending = tg_ws_pending_create(4, 1000);
    CHECK(pending != NULL);
    if (pending == NULL) {
        return;
    }
    CHECK(tg_ws_pending_add(pending, 20, &conn, 0));
    /* expires = 1000; now >= expires — просрочено. */
    CHECK(tg_ws_pending_take(pending, 20, 1000) == NULL);
    CHECK(tg_ws_pending_count(pending) == 0);

    CHECK(tg_ws_pending_add(pending, 21, &conn, 0));
    CHECK(tg_ws_pending_add(pending, 22, &conn, 0));
    CHECK(tg_ws_pending_purge(pending, 500) == 0);
    CHECK(tg_ws_pending_purge(pending, 1500) == 2);
    CHECK(tg_ws_pending_count(pending) == 0);

    tg_ws_pending_destroy(pending);
}

static void test_remove_conn(void)
{
    int conn_a = 1;
    int conn_b = 2;
    tg_ws_pending_t *pending = tg_ws_pending_create(8, 10000);
    CHECK(pending != NULL);
    if (pending == NULL) {
        return;
    }
    CHECK(tg_ws_pending_add(pending, 30, &conn_a, 0));
    CHECK(tg_ws_pending_add(pending, 31, &conn_a, 0));
    CHECK(tg_ws_pending_add(pending, 32, &conn_b, 0));
    tg_ws_pending_remove_conn(pending, &conn_a);
    CHECK(tg_ws_pending_count(pending) == 1);
    CHECK(tg_ws_pending_take(pending, 32, 10) == &conn_b);
    tg_ws_pending_remove_conn(pending, NULL);
    tg_ws_pending_destroy(pending);
}

static void test_overflow(void)
{
    int conn_a = 1;
    int conn_b = 2;
    int conn_c = 3;
    tg_ws_pending_t *pending = tg_ws_pending_create(2, 1000);
    CHECK(pending != NULL);
    if (pending == NULL) {
        return;
    }
    CHECK(tg_ws_pending_add(pending, 40, &conn_a, 0));
    CHECK(tg_ws_pending_add(pending, 41, &conn_b, 100));
    /* Вытесняется самая старая запись (40, expires=1000). */
    CHECK(tg_ws_pending_add(pending, 42, &conn_c, 200));
    CHECK(tg_ws_pending_count(pending) == 2);
    CHECK(tg_ws_pending_take(pending, 40, 200) == NULL);
    CHECK(tg_ws_pending_take(pending, 41, 200) == &conn_b);
    CHECK(tg_ws_pending_take(pending, 42, 200) == &conn_c);
    tg_ws_pending_destroy(pending);
}

static void test_invalid(void)
{
    int conn = 1;
    CHECK(tg_ws_pending_create(0, 1000) == NULL);
    CHECK(!tg_ws_pending_add(NULL, 1, &conn, 0));
    tg_ws_pending_t *pending = tg_ws_pending_create(2, 1000);
    CHECK(pending != NULL);
    if (pending != NULL) {
        CHECK(!tg_ws_pending_add(pending, 0, &conn, 0));
        CHECK(!tg_ws_pending_add(pending, 1, NULL, 0));
        CHECK(!tg_ws_pending_remove(NULL, 1));
        CHECK(tg_ws_pending_take(NULL, 1, 0) == NULL);
        CHECK(tg_ws_pending_purge(NULL, 0) == 0);
        tg_ws_pending_destroy(pending);
    }
    CHECK(tg_ws_pending_count(NULL) == 0);
    tg_ws_pending_destroy(NULL);
}

int main(void)
{
    test_basic();
    test_expiry();
    test_remove_conn();
    test_overflow();
    test_invalid();
    if (g_failures != 0) {
        (void)fprintf(stderr, "%d check(s) failed\n", g_failures);
        return EXIT_FAILURE;
    }
    (void)printf("ws_pending: ok\n");
    return EXIT_SUCCESS;
}

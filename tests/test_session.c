/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tgpwa/session.h"

static int g_failures;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            g_failures++;                                                                          \
        }                                                                                          \
    } while (0)

static bool token_charset_ok(const char *token)
{
    if (strlen(token) != TG_SESSION_TOKEN_CHARS) {
        return false;
    }
    for (size_t i = 0; i < TG_SESSION_TOKEN_CHARS; i++) {
        const char c = token[i];
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '-' || c == '_';
        if (!ok) {
            return false;
        }
    }
    return true;
}

static void test_password(void)
{
    tg_password_t pw;
    memset(&pw, 0, sizeof(pw));
    CHECK(!tg_password_check(&pw, "secret"));

    CHECK(tg_password_from_plaintext(&pw, "") == TG_ERR_INVAL);
    CHECK(tg_password_from_plaintext(&pw, "correct horse battery staple") == TG_OK);
    CHECK(pw.configured);
    CHECK(tg_password_check(&pw, "correct horse battery staple"));
    CHECK(!tg_password_check(&pw, "wrong"));
    CHECK(!tg_password_check(&pw, ""));

    tg_password_clear(&pw);
    CHECK(!pw.configured);
    CHECK(!tg_password_check(&pw, "correct horse battery staple"));
}

static void test_sessions(void)
{
    tg_session_store_t *store = tg_session_store_create(2, 1000);
    CHECK(store != NULL);
    if (store == NULL) {
        return;
    }

    char t1[TG_SESSION_TOKEN_STRLEN];
    char t2[TG_SESSION_TOKEN_STRLEN];
    char t3[TG_SESSION_TOKEN_STRLEN];
    const uint64_t now = 1000000u;

    CHECK(tg_session_create(store, now, t1, sizeof(t1)) == TG_OK);
    CHECK(token_charset_ok(t1));
    CHECK(tg_session_create(store, now, t2, sizeof(t2)) == TG_OK);
    CHECK(token_charset_ok(t2));
    CHECK(strcmp(t1, t2) != 0);
    CHECK(tg_session_count(store) == 2);
    CHECK(tg_session_check(store, t1, now));
    CHECK(tg_session_check(store, t2, now));

    /* Третья сессия вытесняет самую старую (t1). */
    CHECK(tg_session_create(store, now + 100u, t3, sizeof(t3)) == TG_OK);
    CHECK(tg_session_count(store) == 2);
    CHECK(!tg_session_check(store, t1, now));
    CHECK(tg_session_check(store, t2, now));
    CHECK(tg_session_check(store, t3, now));

    /* Истечение по TTL. */
    CHECK(!tg_session_check(store, t2, now + 1001u));
    CHECK(tg_session_count(store) == 1);
    CHECK(tg_session_check(store, t3, now + 1001u));

    /* Отзыв. */
    CHECK(tg_session_revoke(store, t3));
    CHECK(!tg_session_revoke(store, t3));
    CHECK(!tg_session_check(store, t3, now));
    CHECK(tg_session_count(store) == 0);

    /* Некорректные токены. */
    CHECK(!tg_session_check(store, NULL, now));
    CHECK(!tg_session_check(store, "", now));
    CHECK(!tg_session_check(store, "short", now));
    CHECK(!tg_session_check(store, "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!", now));

    /* Маленький выходной буфер. */
    char small[8];
    CHECK(tg_session_create(store, now, small, sizeof(small)) == TG_ERR_INVAL);

    tg_session_store_destroy(store);
}

static void test_defaults(void)
{
    tg_session_store_t *store = tg_session_store_create(0, 0);
    CHECK(store != NULL);
    if (store == NULL) {
        return;
    }
    char token[TG_SESSION_TOKEN_STRLEN];
    CHECK(tg_session_create(store, 1u, token, sizeof(token)) == TG_OK);
    CHECK(tg_session_check(store, token, 2u));
    /* TTL по умолчанию — 7 дней; через 8 дней сессия истекла. */
    CHECK(!tg_session_check(store, token, 1u + TG_SESSION_DEFAULT_TTL_MS + 1u));
    tg_session_store_destroy(store);
}

int main(void)
{
    test_password();
    test_sessions();
    test_defaults();

    if (g_failures != 0) {
        (void)fprintf(stderr, "test_session: %d проверок провалено\n", g_failures);
        return 1;
    }
    (void)printf("test_session: ok\n");
    return 0;
}

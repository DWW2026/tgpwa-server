/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_SESSION_H
#define TGPWA_SESSION_H

#include "tgpwa/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Аутентификация PWA: пароль → cookie-сессия.
 *
 * Пароль хранится только в виде scrypt-хеша с солью (пароль в открытом виде
 * живёт в памяти процесса лишь на старте, затем зануляется). Сессии — в RAM,
 * фиксированная ёмкость, абсолютный TTL. Токен — 32 случайных байта в
 * base64url без паддинга (43 символа), в cookie уходит только он.
 *
 * Модуль не потокобезопасен: один экземпляр на поток (как и HTTP-сервер). */

#define TG_SESSION_TOKEN_BYTES 32u
#define TG_SESSION_TOKEN_CHARS 43u /* ceil(32/3)*4 без паддинга */
#define TG_SESSION_TOKEN_STRLEN (TG_SESSION_TOKEN_CHARS + 1u)
#define TG_SESSION_DEFAULT_CAPACITY 64u
#define TG_SESSION_DEFAULT_TTL_MS (7ull * 24ull * 60ull * 60ull * 1000ull)
#define TG_PASSWORD_MAX_LEN 256u

typedef struct {
    uint8_t salt[16];
    uint8_t hash[32];
    bool configured;
} tg_password_t;

/* Деривация scrypt (N=2^15, r=8, p=1) со случайной солью. */
tg_status_t tg_password_from_plaintext(tg_password_t *pw, const char *password);
/* Постоянное по времени сравнение; false, если пароль не сконфигурирован. */
bool tg_password_check(const tg_password_t *pw, const char *password);
void tg_password_clear(tg_password_t *pw);

typedef struct tg_session_store tg_session_store_t;

/* capacity == 0 — TG_SESSION_DEFAULT_CAPACITY, ttl_ms == 0 — TTL по умолчанию. */
tg_session_store_t *tg_session_store_create(size_t capacity, uint64_t ttl_ms);
void tg_session_store_destroy(tg_session_store_t *store);

/* Создаёт сессию и возвращает токен (NUL-терминированный). При переполнении
 * вытесняет самую старую сессию. out_size >= TG_SESSION_TOKEN_STRLEN. */
tg_status_t tg_session_create(tg_session_store_t *store, uint64_t now_ms, char *out,
                              size_t out_size);

/* Проверяет токен и срок; истёкшие сессии удаляются на лету. */
bool tg_session_check(tg_session_store_t *store, const char *token, uint64_t now_ms);

/* Удаляет конкретную сессию. false — токен не найден. */
bool tg_session_revoke(tg_session_store_t *store, const char *token);

/* Удаляет истёкшие сессии. */
void tg_session_purge(tg_session_store_t *store, uint64_t now_ms);

size_t tg_session_count(const tg_session_store_t *store);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_SESSION_H */

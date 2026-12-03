/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/session.h"

#include <stdlib.h>
#include <string.h>

#include "tgpwa/crypto.h"
#include "tgpwa/util.h"

/* ------------------------------------------------------------------------- */
/* base64url без паддинга                                                    */
/* ------------------------------------------------------------------------- */

static const char B64URL_ALPHABET[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static int b64url_value(char c)
{
    if (c >= 'A' && c <= 'Z') {
        return c - 'A';
    }
    if (c >= 'a' && c <= 'z') {
        return c - 'a' + 26;
    }
    if (c >= '0' && c <= '9') {
        return c - '0' + 52;
    }
    if (c == '-') {
        return 62;
    }
    if (c == '_') {
        return 63;
    }
    return -1;
}

/* Кодирует 32 байта в 43 символа + NUL. */
static tg_status_t b64url_encode(const uint8_t *in, size_t in_len, char *out, size_t out_size)
{
    const size_t need = (in_len * 4u + 2u) / 3u;
    if (out == NULL || out_size < need + 1u) {
        return TG_ERR_TOOBIG;
    }
    size_t o = 0;
    size_t i = 0;
    while (i + 3u <= in_len) {
        const uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1u] << 8) | in[i + 2u];
        out[o++] = B64URL_ALPHABET[(v >> 18) & 0x3fu];
        out[o++] = B64URL_ALPHABET[(v >> 12) & 0x3fu];
        out[o++] = B64URL_ALPHABET[(v >> 6) & 0x3fu];
        out[o++] = B64URL_ALPHABET[v & 0x3fu];
        i += 3u;
    }
    const size_t rem = in_len - i;
    if (rem == 1u) {
        const uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = B64URL_ALPHABET[(v >> 18) & 0x3fu];
        out[o++] = B64URL_ALPHABET[(v >> 12) & 0x3fu];
    } else if (rem == 2u) {
        const uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1u] << 8);
        out[o++] = B64URL_ALPHABET[(v >> 18) & 0x3fu];
        out[o++] = B64URL_ALPHABET[(v >> 12) & 0x3fu];
        out[o++] = B64URL_ALPHABET[(v >> 6) & 0x3fu];
    }
    out[o] = '\0';
    return TG_OK;
}

/* Декодирует строку фиксированной длины (43) обратно в 32 байта. */
static bool b64url_decode32(const char *in, uint8_t out[TG_SESSION_TOKEN_BYTES])
{
    if (in == NULL || strlen(in) != TG_SESSION_TOKEN_CHARS) {
        return false;
    }
    size_t o = 0;
    size_t i = 0;
    while (i + 4u <= TG_SESSION_TOKEN_CHARS) {
        int v[4];
        for (size_t k = 0; k < 4u; k++) {
            v[k] = b64url_value(in[i + k]);
            if (v[k] < 0) {
                return false;
            }
        }
        const uint32_t acc = ((uint32_t)v[0] << 18) | ((uint32_t)v[1] << 12) |
                             ((uint32_t)v[2] << 6) | (uint32_t)v[3];
        if (o + 3u > TG_SESSION_TOKEN_BYTES) {
            return false;
        }
        out[o++] = (uint8_t)(acc >> 16);
        out[o++] = (uint8_t)(acc >> 8);
        out[o++] = (uint8_t)acc;
        i += 4u;
    }
    const size_t rem = TG_SESSION_TOKEN_CHARS - i; /* 3 */
    if (rem == 3u) {
        int v[3];
        for (size_t k = 0; k < 3u; k++) {
            v[k] = b64url_value(in[i + k]);
            if (v[k] < 0) {
                return false;
            }
        }
        const uint32_t acc =
            ((uint32_t)v[0] << 18) | ((uint32_t)v[1] << 12) | ((uint32_t)v[2] << 6);
        if (o + 2u > TG_SESSION_TOKEN_BYTES) {
            return false;
        }
        out[o++] = (uint8_t)(acc >> 16);
        out[o++] = (uint8_t)(acc >> 8);
    }
    return o == TG_SESSION_TOKEN_BYTES;
}

/* ------------------------------------------------------------------------- */
/* Пароль                                                                    */
/* ------------------------------------------------------------------------- */

tg_status_t tg_password_from_plaintext(tg_password_t *pw, const char *password)
{
    if (pw == NULL || password == NULL) {
        return TG_ERR_INVAL;
    }
    memset(pw, 0, sizeof(*pw));
    const size_t len = strlen(password);
    if (len == 0 || len > TG_PASSWORD_MAX_LEN) {
        return TG_ERR_INVAL;
    }
    if (tg_random_bytes(pw->salt, sizeof(pw->salt)) != TG_OK) {
        return TG_ERR_IO;
    }
    const tg_status_t st = tg_aead_key_from_password(password, pw->salt, pw->hash);
    if (st != TG_OK) {
        memset(pw, 0, sizeof(*pw));
        return st;
    }
    pw->configured = true;
    return TG_OK;
}

bool tg_password_check(const tg_password_t *pw, const char *password)
{
    if (pw == NULL || !pw->configured || password == NULL) {
        return false;
    }
    const size_t len = strlen(password);
    if (len == 0 || len > TG_PASSWORD_MAX_LEN) {
        return false;
    }
    uint8_t derived[32];
    memset(derived, 0, sizeof(derived));
    const bool ok = tg_aead_key_from_password(password, pw->salt, derived) == TG_OK &&
                    tg_constant_time_eq(derived, pw->hash, sizeof(derived));
    tg_secure_zero(derived, sizeof(derived));
    return ok;
}

void tg_password_clear(tg_password_t *pw)
{
    if (pw != NULL) {
        tg_secure_zero(pw, sizeof(*pw));
    }
}

/* ------------------------------------------------------------------------- */
/* Сессии                                                                    */
/* ------------------------------------------------------------------------- */

typedef struct {
    uint8_t token[TG_SESSION_TOKEN_BYTES];
    uint64_t created_ms;
    bool active;
} session_slot_t;

struct tg_session_store {
    session_slot_t *slots;
    size_t capacity;
    size_t count;
    uint64_t ttl_ms;
};

tg_session_store_t *tg_session_store_create(size_t capacity, uint64_t ttl_ms)
{
    tg_session_store_t *store = calloc(1, sizeof(*store));
    if (store == NULL) {
        return NULL;
    }
    store->capacity = (capacity == 0) ? TG_SESSION_DEFAULT_CAPACITY : capacity;
    store->ttl_ms = (ttl_ms == 0) ? TG_SESSION_DEFAULT_TTL_MS : ttl_ms;
    store->slots = calloc(store->capacity, sizeof(*store->slots));
    if (store->slots == NULL) {
        free(store);
        return NULL;
    }
    return store;
}

void tg_session_store_destroy(tg_session_store_t *store)
{
    if (store == NULL) {
        return;
    }
    tg_secure_zero(store->slots, store->capacity * sizeof(*store->slots));
    free(store->slots);
    free(store);
}

static bool session_expired(const tg_session_store_t *store, const session_slot_t *slot,
                            uint64_t now_ms)
{
    return slot->active && now_ms > slot->created_ms && now_ms - slot->created_ms > store->ttl_ms;
}

void tg_session_purge(tg_session_store_t *store, uint64_t now_ms)
{
    if (store == NULL) {
        return;
    }
    for (size_t i = 0; i < store->capacity; i++) {
        if (session_expired(store, &store->slots[i], now_ms)) {
            tg_secure_zero(store->slots[i].token, sizeof(store->slots[i].token));
            store->slots[i].active = false;
            store->slots[i].created_ms = 0;
            if (store->count > 0) {
                store->count--;
            }
        }
    }
}

tg_status_t tg_session_create(tg_session_store_t *store, uint64_t now_ms, char *out,
                              size_t out_size)
{
    if (store == NULL || out == NULL || out_size < TG_SESSION_TOKEN_STRLEN) {
        return TG_ERR_INVAL;
    }
    tg_session_purge(store, now_ms);

    session_slot_t *slot = NULL;
    for (size_t i = 0; i < store->capacity; i++) {
        if (!store->slots[i].active) {
            slot = &store->slots[i];
            break;
        }
    }
    if (slot == NULL) {
        /* Все заняты: вытесняем самую старую сессию. */
        slot = &store->slots[0];
        for (size_t i = 1; i < store->capacity; i++) {
            if (store->slots[i].created_ms < slot->created_ms) {
                slot = &store->slots[i];
            }
        }
        tg_secure_zero(slot->token, sizeof(slot->token));
        store->count--;
    }

    uint8_t token[TG_SESSION_TOKEN_BYTES];
    if (tg_random_bytes(token, sizeof(token)) != TG_OK) {
        return TG_ERR_IO;
    }
    memcpy(slot->token, token, sizeof(token));
    tg_secure_zero(token, sizeof(token));
    slot->created_ms = now_ms;
    slot->active = true;
    store->count++;

    const tg_status_t st = b64url_encode(slot->token, sizeof(slot->token), out, out_size);
    if (st != TG_OK) {
        tg_secure_zero(slot->token, sizeof(slot->token));
        slot->active = false;
        store->count--;
        return st;
    }
    return TG_OK;
}

bool tg_session_check(tg_session_store_t *store, const char *token, uint64_t now_ms)
{
    if (store == NULL || token == NULL) {
        return false;
    }
    uint8_t raw[TG_SESSION_TOKEN_BYTES];
    if (!b64url_decode32(token, raw)) {
        return false;
    }
    bool found = false;
    for (size_t i = 0; i < store->capacity; i++) {
        session_slot_t *slot = &store->slots[i];
        if (!slot->active) {
            continue;
        }
        if (session_expired(store, slot, now_ms)) {
            tg_secure_zero(slot->token, sizeof(slot->token));
            slot->active = false;
            slot->created_ms = 0;
            if (store->count > 0) {
                store->count--;
            }
            continue;
        }
        if (tg_constant_time_eq(slot->token, raw, sizeof(raw))) {
            found = true;
            break;
        }
    }
    tg_secure_zero(raw, sizeof(raw));
    return found;
}

bool tg_session_revoke(tg_session_store_t *store, const char *token)
{
    if (store == NULL || token == NULL) {
        return false;
    }
    uint8_t raw[TG_SESSION_TOKEN_BYTES];
    if (!b64url_decode32(token, raw)) {
        return false;
    }
    bool revoked = false;
    for (size_t i = 0; i < store->capacity; i++) {
        session_slot_t *slot = &store->slots[i];
        if (!slot->active) {
            continue;
        }
        if (tg_constant_time_eq(slot->token, raw, sizeof(raw))) {
            tg_secure_zero(slot->token, sizeof(slot->token));
            slot->active = false;
            slot->created_ms = 0;
            if (store->count > 0) {
                store->count--;
            }
            revoked = true;
            break;
        }
    }
    tg_secure_zero(raw, sizeof(raw));
    return revoked;
}

size_t tg_session_count(const tg_session_store_t *store)
{
    return (store != NULL) ? store->count : 0;
}

/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_COMMON_H
#define TGPWA_COMMON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TG_VERSION_MAJOR 0
#define TG_VERSION_MINOR 1
#define TG_VERSION_PATCH 0
#define TG_VERSION_STRING "0.1.0"

#define TG_ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))
#define TG_UNUSED(x) ((void)(x))
#define TG_MIN(a, b) (((a) < (b)) ? (a) : (b))
#define TG_MAX(a, b) (((a) > (b)) ? (a) : (b))
#define TG_CLAMP(v, lo, hi) (TG_MIN(TG_MAX((v), (lo)), (hi)))

/* Жёсткие пределы, заданные требованиями безопасности. */
#define TG_MAX_HTTP_HEADER_BYTES (8u * 1024u)
#define TG_MAX_WS_FRAME_BYTES (64u * 1024u)
#define TG_MAX_PATH_BYTES 512u
#define TG_MAX_JSON_DEPTH 32u

/* Не владеющая байтовая строка: удобна для разбора без аллокаций. */
typedef struct {
    const uint8_t *data;
    size_t len;
} tg_str_t;

static inline tg_str_t tg_str(const char *s)
{
    tg_str_t r = { (const uint8_t *)s, 0 };
    if (s != NULL) {
        while (s[r.len] != '\0') {
            r.len++;
        }
    }
    return r;
}

static inline tg_str_t tg_str_n(const void *p, size_t len)
{
    tg_str_t r = { (const uint8_t *)p, len };
    return r;
}

typedef enum {
    TG_OK = 0,
    TG_ERR_INVAL = -1,
    TG_ERR_NOMEM = -2,
    TG_ERR_IO = -3,
    TG_ERR_AGAIN = -4,
    TG_ERR_TOOBIG = -5,
    TG_ERR_FORMAT = -6,
    TG_ERR_STATE = -7,
    TG_ERR_AUTH = -8,
    TG_ERR_SIG = -9,
    TG_ERR_EXPIRED = -10,
    TG_ERR_UNSUPPORTED = -11,
    TG_ERR_NOTFOUND = -12
} tg_status_t;

const char *tg_status_str(tg_status_t st);
bool tg_str_eq(tg_str_t a, tg_str_t b);
bool tg_str_eq_cstr(tg_str_t a, const char *b);
bool tg_str_has_prefix(tg_str_t s, const char *prefix);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_COMMON_H */

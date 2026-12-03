/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/template.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} outbuf_t;

static bool outbuf_reserve(outbuf_t *buf, size_t extra)
{
    if (extra > SIZE_MAX - buf->len - 1u) {
        return false;
    }
    const size_t need = buf->len + extra + 1u;
    if (need <= buf->cap) {
        return true;
    }
    size_t cap = (buf->cap == 0) ? 256u : buf->cap;
    while (cap < need) {
        if (cap > SIZE_MAX / 2u) {
            cap = need;
            break;
        }
        cap *= 2u;
    }
    char *grown = realloc(buf->data, cap);
    if (grown == NULL) {
        return false;
    }
    buf->data = grown;
    buf->cap = cap;
    return true;
}

static bool outbuf_append(outbuf_t *buf, const char *data, size_t len)
{
    if (!outbuf_reserve(buf, len)) {
        return false;
    }
    memcpy(buf->data + buf->len, data, len);
    buf->len += len;
    buf->data[buf->len] = '\0';
    return true;
}

/* Сущности собираются посимвольно: литералы с "&...;" подвержены
 * случайному раскодированию при генерации и копировании исходников. */
static const char ENT_AMP[] = { '&', 'a', 'm', 'p', ';', '\0' };
static const char ENT_LT[] = { '&', 'l', 't', ';', '\0' };
static const char ENT_GT[] = { '&', 'g', 't', ';', '\0' };
static const char ENT_QUOT[] = { '&', 'q', 'u', 'o', 't', ';', '\0' };
static const char ENT_APOS[] = { '&', '#', '3', '9', ';', '\0' };
static const char ENT_SLASH[] = { '&', '#', '4', '7', ';', '\0' };

size_t tg_html_escape(const char *in, size_t len, char *out, size_t out_size)
{
    size_t written = 0;
    for (size_t i = 0; i < len; i++) {
        const char *replacement = NULL;
        switch (in[i]) {
        case '&':
            replacement = ENT_AMP;
            break;
        case '<':
            replacement = ENT_LT;
            break;
        case '>':
            replacement = ENT_GT;
            break;
        case '"':
            replacement = ENT_QUOT;
            break;
        case '\'':
            replacement = ENT_APOS;
            break;
        case '/':
            replacement = ENT_SLASH;
            break;
        default:
            break;
        }

        const size_t add = (replacement != NULL) ? strlen(replacement) : 1u;
        if (out_size == 0 || written + add >= out_size) {
            if (out_size > 0) {
                out[written] = '\0';
            }
            return written;
        }
        if (replacement != NULL) {
            memcpy(out + written, replacement, add);
        } else {
            out[written] = in[i];
        }
        written += add;
    }
    if (out_size > 0) {
        out[written] = '\0';
    }
    return written;
}

/* Ищет закрывающий {{/if}} с учётом вложенности. Возвращает позицию после него. */
static bool find_if_end(const char *tpl, size_t len, size_t start, size_t *body_end,
                        size_t *after_end)
{
    unsigned depth = 0;
    size_t pos = start;
    while (pos + 4u <= len) {
        if (tpl[pos] == '{' && tpl[pos + 1u] == '{') {
            if (pos + 6u <= len && memcmp(tpl + pos, "{{#if ", 6) == 0) {
                depth++;
                pos += 6u;
                continue;
            }
            if (pos + 7u <= len && memcmp(tpl + pos, "{{/if}}", 7) == 0) {
                if (depth == 0) {
                    *body_end = pos;
                    *after_end = pos + 7u;
                    return true;
                }
                depth--;
                pos += 7u;
                continue;
            }
        }
        pos++;
    }
    return false;
}

static tg_status_t render_range(const char *tpl, size_t len, tg_tpl_lookup_fn lookup, void *ctx,
                                outbuf_t *out, unsigned depth)
{
    if (depth > TG_TPL_MAX_DEPTH) {
        return TG_ERR_TOOBIG;
    }

    size_t i = 0;
    while (i < len) {
        if (tpl[i] != '{' || i + 1u >= len || tpl[i + 1u] != '{') {
            if (!outbuf_append(out, tpl + i, 1)) {
                return TG_ERR_NOMEM;
            }
            i++;
            continue;
        }

        /* {{{raw}}} */
        if (i + 2u < len && tpl[i + 2u] == '{') {
            const char *close = NULL;
            for (size_t k = i + 3u; k + 2u < len; k++) {
                if (tpl[k] == '}' && tpl[k + 1u] == '}' && tpl[k + 2u] == '}') {
                    close = tpl + k;
                    break;
                }
            }
            if (close == NULL) {
                return TG_ERR_FORMAT;
            }
            const char *key = tpl + i + 3u;
            const size_t key_len = (size_t)(close - key);
            tg_str_t value = { NULL, 0 };
            bool truthy = false;
            if (lookup != NULL && key_len > 0 && key_len < 128u) {
                (void)lookup(ctx, key, key_len, &value, &truthy);
            }
            if (value.data != NULL && value.len > 0 &&
                !outbuf_append(out, (const char *)value.data, value.len)) {
                return TG_ERR_NOMEM;
            }
            i = (size_t)(close - tpl) + 3u;
            continue;
        }

        /* {{#if key}} */
        if (i + 6u <= len && memcmp(tpl + i, "{{#if ", 6) == 0) {
            const char *key_start = tpl + i + 6u;
            const char *close = NULL;
            for (size_t k = (size_t)(key_start - tpl); k + 1u < len; k++) {
                if (tpl[k] == '}' && tpl[k + 1u] == '}') {
                    close = tpl + k;
                    break;
                }
            }
            if (close == NULL) {
                return TG_ERR_FORMAT;
            }
            const size_t key_len = (size_t)(close - key_start);
            if (key_len == 0 || key_len >= 128u) {
                return TG_ERR_FORMAT;
            }

            size_t body_end = 0;
            size_t after_end = 0;
            if (!find_if_end(tpl, len, (size_t)(close - tpl) + 2u, &body_end, &after_end)) {
                return TG_ERR_FORMAT;
            }

            tg_str_t value = { NULL, 0 };
            bool truthy = false;
            if (lookup != NULL) {
                (void)lookup(ctx, key_start, key_len, &value, &truthy);
            }

            if (truthy) {
                const tg_status_t st = render_range(tpl + (close - tpl) + 2u,
                                                    body_end - ((size_t)(close - tpl) + 2u),
                                                    lookup, ctx, out, depth + 1u);
                if (st != TG_OK) {
                    return st;
                }
            }
            i = after_end;
            continue;
        }

        /* {{key}} */
        const char *close = NULL;
        for (size_t k = i + 2u; k + 1u < len; k++) {
            if (tpl[k] == '}' && tpl[k + 1u] == '}') {
                close = tpl + k;
                break;
            }
        }
        if (close == NULL) {
            return TG_ERR_FORMAT;
        }
        const char *key = tpl + i + 2u;
        const size_t key_len = (size_t)(close - key);
        if (key_len == 0 || key_len >= 128u) {
            return TG_ERR_FORMAT;
        }

        tg_str_t value = { NULL, 0 };
        bool truthy = false;
        if (lookup != NULL) {
            (void)lookup(ctx, key, key_len, &value, &truthy);
        }
        if (value.data != NULL && value.len > 0) {
            const size_t need = value.len * 6u + 1u;
            char *escaped = malloc(need);
            if (escaped == NULL) {
                return TG_ERR_NOMEM;
            }
            const size_t escaped_len =
                tg_html_escape((const char *)value.data, value.len, escaped, need);
            const bool ok = outbuf_append(out, escaped, escaped_len);
            free(escaped);
            if (!ok) {
                return TG_ERR_NOMEM;
            }
        }
        i = (size_t)(close - tpl) + 2u;
    }
    return TG_OK;
}

tg_status_t tg_tpl_render(const char *tpl, size_t tpl_len, tg_tpl_lookup_fn lookup, void *ctx,
                          char **out, size_t *out_len)
{
    if (tpl == NULL || out == NULL || out_len == NULL) {
        return TG_ERR_INVAL;
    }

    outbuf_t buf = { NULL, 0, 0 };
    if (!outbuf_reserve(&buf, 0)) {
        return TG_ERR_NOMEM;
    }
    buf.data[0] = '\0';

    const tg_status_t st = render_range(tpl, tpl_len, lookup, ctx, &buf, 0);
    if (st != TG_OK) {
        free(buf.data);
        return st;
    }

    *out = buf.data;
    *out_len = buf.len;
    return TG_OK;
}

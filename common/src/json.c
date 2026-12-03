/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/json.h"

#include <string.h>

#include "tgpwa/util.h"

typedef struct {
    const char *buf;
    size_t len;
    size_t pos;
    tg_json_doc_t *doc;
} parser_t;

static void skip_ws(parser_t *p)
{
    while (p->pos < p->len) {
        const char c = p->buf[p->pos];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            p->pos++;
        } else {
            break;
        }
    }
}

static tg_json_value_t *node_new(parser_t *p)
{
    if (p->doc->count >= TG_JSON_MAX_NODES) {
        return NULL;
    }
    tg_json_value_t *v = &p->doc->nodes[p->doc->count++];
    memset(v, 0, sizeof(*v));
    return v;
}

static bool hex4_at(const char *buf, size_t len, size_t *pos, unsigned *out)
{
    if (*pos + 4u > len) {
        return false;
    }
    unsigned value = 0;
    for (unsigned i = 0; i < 4u; i++) {
        const char c = buf[*pos];
        value <<= 4;
        if (c >= '0' && c <= '9') {
            value |= (unsigned)(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            value |= (unsigned)(c - 'a' + 10);
        } else if (c >= 'A' && c <= 'F') {
            value |= (unsigned)(c - 'A' + 10);
        } else {
            return false;
        }
        (*pos)++;
    }
    *out = value;
    return true;
}

/* Разбор строки: текущий символ — открывающая кавычка. raw — содержимое без кавычек. */
static tg_status_t parse_string_raw(parser_t *p, tg_str_t *raw)
{
    if (p->pos >= p->len || p->buf[p->pos] != '"') {
        return TG_ERR_FORMAT;
    }
    p->pos++;
    const size_t start = p->pos;

    while (p->pos < p->len) {
        const unsigned char c = (unsigned char)p->buf[p->pos];
        if (c == '"') {
            *raw = tg_str_n(p->buf + start, p->pos - start);
            p->pos++;
            return TG_OK;
        }
        if (c < 0x20u) {
            return TG_ERR_FORMAT;
        }
        if (c != '\\') {
            p->pos++;
            continue;
        }

        p->pos++;
        if (p->pos >= p->len) {
            return TG_ERR_FORMAT;
        }
        const char esc = p->buf[p->pos++];
        switch (esc) {
        case '"':
        case '\\':
        case '/':
        case 'b':
        case 'f':
        case 'n':
        case 'r':
        case 't':
            break;
        case 'u': {
            unsigned cp = 0;
            if (!hex4_at(p->buf, p->len, &p->pos, &cp)) {
                return TG_ERR_FORMAT;
            }
            if (cp >= 0xD800u && cp <= 0xDBFFu) {
                /* Старший суррогат обязан сопровождаться младшим. */
                if (p->pos + 2u > p->len || p->buf[p->pos] != '\\' ||
                    p->buf[p->pos + 1u] != 'u') {
                    return TG_ERR_FORMAT;
                }
                p->pos += 2;
                unsigned low = 0;
                if (!hex4_at(p->buf, p->len, &p->pos, &low)) {
                    return TG_ERR_FORMAT;
                }
                if (low < 0xDC00u || low > 0xDFFFu) {
                    return TG_ERR_FORMAT;
                }
            } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                return TG_ERR_FORMAT;
            }
            break;
        }
        default:
            return TG_ERR_FORMAT;
        }
    }
    return TG_ERR_FORMAT;
}

static tg_status_t parse_number(parser_t *p, tg_str_t *raw)
{
    const size_t start = p->pos;
    if (p->pos < p->len && p->buf[p->pos] == '-') {
        p->pos++;
    }
    if (p->pos >= p->len) {
        return TG_ERR_FORMAT;
    }

    if (p->buf[p->pos] == '0') {
        p->pos++;
    } else if (p->buf[p->pos] >= '1' && p->buf[p->pos] <= '9') {
        while (p->pos < p->len && p->buf[p->pos] >= '0' && p->buf[p->pos] <= '9') {
            p->pos++;
        }
    } else {
        return TG_ERR_FORMAT;
    }

    if (p->pos < p->len && p->buf[p->pos] == '.') {
        p->pos++;
        if (p->pos >= p->len || p->buf[p->pos] < '0' || p->buf[p->pos] > '9') {
            return TG_ERR_FORMAT;
        }
        while (p->pos < p->len && p->buf[p->pos] >= '0' && p->buf[p->pos] <= '9') {
            p->pos++;
        }
    }

    if (p->pos < p->len && (p->buf[p->pos] == 'e' || p->buf[p->pos] == 'E')) {
        p->pos++;
        if (p->pos < p->len && (p->buf[p->pos] == '+' || p->buf[p->pos] == '-')) {
            p->pos++;
        }
        if (p->pos >= p->len || p->buf[p->pos] < '0' || p->buf[p->pos] > '9') {
            return TG_ERR_FORMAT;
        }
        while (p->pos < p->len && p->buf[p->pos] >= '0' && p->buf[p->pos] <= '9') {
            p->pos++;
        }
    }

    *raw = tg_str_n(p->buf + start, p->pos - start);
    return TG_OK;
}

static bool match_literal(parser_t *p, const char *lit)
{
    const size_t lit_len = strlen(lit);
    if (p->pos + lit_len > p->len) {
        return false;
    }
    if (memcmp(p->buf + p->pos, lit, lit_len) != 0) {
        return false;
    }
    p->pos += lit_len;
    return true;
}

static tg_status_t parse_value(parser_t *p, unsigned depth, tg_json_value_t **out);

static tg_status_t parse_array(parser_t *p, unsigned depth, tg_json_value_t *v)
{
    p->pos++; /* '[' */
    v->type = TG_JSON_ARRAY;

    skip_ws(p);
    if (p->pos < p->len && p->buf[p->pos] == ']') {
        p->pos++;
        return TG_OK;
    }

    tg_json_value_t *last = NULL;
    for (;;) {
        tg_json_value_t *item = NULL;
        const tg_status_t st = parse_value(p, depth + 1u, &item);
        if (st != TG_OK) {
            return st;
        }
        if (last == NULL) {
            v->child = item;
        } else {
            last->next = item;
        }
        last = item;

        skip_ws(p);
        if (p->pos >= p->len) {
            return TG_ERR_FORMAT;
        }
        if (p->buf[p->pos] == ',') {
            p->pos++;
            continue;
        }
        if (p->buf[p->pos] == ']') {
            p->pos++;
            return TG_OK;
        }
        return TG_ERR_FORMAT;
    }
}

static tg_status_t parse_object(parser_t *p, unsigned depth, tg_json_value_t *v)
{
    p->pos++; /* '{' */
    v->type = TG_JSON_OBJECT;

    skip_ws(p);
    if (p->pos < p->len && p->buf[p->pos] == '}') {
        p->pos++;
        return TG_OK;
    }

    tg_json_value_t *last = NULL;
    for (;;) {
        skip_ws(p);
        tg_str_t key;
        tg_status_t st = parse_string_raw(p, &key);
        if (st != TG_OK) {
            return st;
        }
        for (const tg_json_value_t *c = v->child; c != NULL; c = c->next) {
            if (tg_str_eq(c->key, key)) {
                return TG_ERR_FORMAT; /* дубликат ключа запрещён */
            }
        }

        skip_ws(p);
        if (p->pos >= p->len || p->buf[p->pos] != ':') {
            return TG_ERR_FORMAT;
        }
        p->pos++;

        tg_json_value_t *member = NULL;
        st = parse_value(p, depth + 1u, &member);
        if (st != TG_OK) {
            return st;
        }
        member->key = key;
        if (last == NULL) {
            v->child = member;
        } else {
            last->next = member;
        }
        last = member;

        skip_ws(p);
        if (p->pos >= p->len) {
            return TG_ERR_FORMAT;
        }
        if (p->buf[p->pos] == ',') {
            p->pos++;
            continue;
        }
        if (p->buf[p->pos] == '}') {
            p->pos++;
            return TG_OK;
        }
        return TG_ERR_FORMAT;
    }
}

static tg_status_t parse_value(parser_t *p, unsigned depth, tg_json_value_t **out)
{
    if (depth > TG_JSON_MAX_DEPTH) {
        return TG_ERR_TOOBIG;
    }
    skip_ws(p);
    if (p->pos >= p->len) {
        return TG_ERR_FORMAT;
    }

    tg_json_value_t *v = node_new(p);
    if (v == NULL) {
        return TG_ERR_TOOBIG;
    }

    const char c = p->buf[p->pos];
    tg_status_t st = TG_OK;

    if (c == '{') {
        st = parse_object(p, depth, v);
    } else if (c == '[') {
        st = parse_array(p, depth, v);
    } else if (c == '"') {
        v->type = TG_JSON_STRING;
        st = parse_string_raw(p, &v->raw);
    } else if (c == 't') {
        v->type = TG_JSON_BOOL;
        v->boolean = true;
        if (!match_literal(p, "true")) {
            st = TG_ERR_FORMAT;
        }
    } else if (c == 'f') {
        v->type = TG_JSON_BOOL;
        v->boolean = false;
        if (!match_literal(p, "false")) {
            st = TG_ERR_FORMAT;
        }
    } else if (c == 'n') {
        v->type = TG_JSON_NULL;
        if (!match_literal(p, "null")) {
            st = TG_ERR_FORMAT;
        }
    } else if (c == '-' || (c >= '0' && c <= '9')) {
        v->type = TG_JSON_NUMBER;
        st = parse_number(p, &v->raw);
    } else {
        st = TG_ERR_FORMAT;
    }

    if (st != TG_OK) {
        return st;
    }
    *out = v;
    return TG_OK;
}

tg_status_t tg_json_parse(tg_json_doc_t *doc, const char *buf, size_t len, tg_json_value_t **root)
{
    if (doc == NULL || buf == NULL || root == NULL) {
        return TG_ERR_INVAL;
    }
    doc->count = 0;

    parser_t p = { buf, len, 0, doc };
    tg_json_value_t *r = NULL;
    tg_status_t st = parse_value(&p, 0, &r);
    if (st != TG_OK) {
        return st;
    }
    skip_ws(&p);
    if (p.pos != p.len) {
        return TG_ERR_FORMAT;
    }
    *root = r;
    return TG_OK;
}

const tg_json_value_t *tg_json_get(const tg_json_value_t *obj, const char *key)
{
    if (obj == NULL || key == NULL || obj->type != TG_JSON_OBJECT) {
        return NULL;
    }
    for (const tg_json_value_t *c = obj->child; c != NULL; c = c->next) {
        if (tg_str_eq_cstr(c->key, key)) {
            return c;
        }
    }
    return NULL;
}

bool tg_json_is_null(const tg_json_value_t *v)
{
    return v != NULL && v->type == TG_JSON_NULL;
}

bool tg_json_bool_value(const tg_json_value_t *v, bool *out)
{
    if (v == NULL || out == NULL || v->type != TG_JSON_BOOL) {
        return false;
    }
    *out = v->boolean;
    return true;
}

bool tg_json_string(const tg_json_value_t *v, tg_str_t *out)
{
    if (v == NULL || out == NULL || v->type != TG_JSON_STRING) {
        return false;
    }
    *out = v->raw;
    return true;
}

bool tg_json_u64(const tg_json_value_t *v, uint64_t *out)
{
    if (v == NULL || out == NULL || v->type != TG_JSON_NUMBER) {
        return false;
    }
    return tg_parse_u64(v->raw, out);
}

static bool decode_hex4(tg_str_t raw, size_t *pos, unsigned *out)
{
    return hex4_at((const char *)raw.data, raw.len, pos, out);
}

static size_t utf8_encode(unsigned cp, unsigned char tmp[4])
{
    if (cp < 0x80u) {
        tmp[0] = (unsigned char)cp;
        return 1;
    }
    if (cp < 0x800u) {
        tmp[0] = (unsigned char)(0xC0u | (cp >> 6));
        tmp[1] = (unsigned char)(0x80u | (cp & 0x3Fu));
        return 2;
    }
    if (cp < 0x10000u) {
        tmp[0] = (unsigned char)(0xE0u | (cp >> 12));
        tmp[1] = (unsigned char)(0x80u | ((cp >> 6) & 0x3Fu));
        tmp[2] = (unsigned char)(0x80u | (cp & 0x3Fu));
        return 3;
    }
    tmp[0] = (unsigned char)(0xF0u | (cp >> 18));
    tmp[1] = (unsigned char)(0x80u | ((cp >> 12) & 0x3Fu));
    tmp[2] = (unsigned char)(0x80u | ((cp >> 6) & 0x3Fu));
    tmp[3] = (unsigned char)(0x80u | (cp & 0x3Fu));
    return 4;
}

tg_status_t tg_json_decode_string(tg_str_t raw, char *out, size_t out_size, size_t *out_len)
{
    if (out == NULL || out_size == 0) {
        return TG_ERR_INVAL;
    }

    size_t o = 0;
    size_t i = 0;
    while (i < raw.len) {
        const unsigned char c = raw.data[i];
        if (c != '\\') {
            if (o + 1u >= out_size) {
                return TG_ERR_TOOBIG;
            }
            out[o++] = (char)c;
            i++;
            continue;
        }

        if (i + 1u >= raw.len) {
            return TG_ERR_FORMAT;
        }
        const char esc = (char)raw.data[i + 1u];
        i += 2;

        char ch = '\0';
        switch (esc) {
        case '"':
            ch = '"';
            break;
        case '\\':
            ch = '\\';
            break;
        case '/':
            ch = '/';
            break;
        case 'b':
            ch = '\b';
            break;
        case 'f':
            ch = '\f';
            break;
        case 'n':
            ch = '\n';
            break;
        case 'r':
            ch = '\r';
            break;
        case 't':
            ch = '\t';
            break;
        case 'u': {
            unsigned cp = 0;
            if (!decode_hex4(raw, &i, &cp)) {
                return TG_ERR_FORMAT;
            }
            if (cp >= 0xD800u && cp <= 0xDBFFu) {
                if (i + 1u >= raw.len || raw.data[i] != '\\' || raw.data[i + 1u] != 'u') {
                    return TG_ERR_FORMAT;
                }
                i += 2;
                unsigned low = 0;
                if (!decode_hex4(raw, &i, &low)) {
                    return TG_ERR_FORMAT;
                }
                if (low < 0xDC00u || low > 0xDFFFu) {
                    return TG_ERR_FORMAT;
                }
                cp = 0x10000u + ((cp - 0xD800u) << 10) + (low - 0xDC00u);
            } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                return TG_ERR_FORMAT;
            }

            unsigned char tmp[4];
            const size_t n = utf8_encode(cp, tmp);
            if (o + n >= out_size) {
                return TG_ERR_TOOBIG;
            }
            memcpy(out + o, tmp, n);
            o += n;
            continue;
        }
        default:
            return TG_ERR_FORMAT;
        }

        if (o + 1u >= out_size) {
            return TG_ERR_TOOBIG;
        }
        out[o++] = ch;
    }

    out[o] = '\0';
    if (out_len != NULL) {
        *out_len = o;
    }
    return TG_OK;
}

tg_status_t tg_json_escape(const char *in, size_t len, char *out, size_t out_size)
{
    if (out == NULL || out_size < 2u) {
        return TG_ERR_INVAL;
    }

    static const char HEX[] = "0123456789abcdef";
    size_t o = 0;
    out[o++] = '"';

    for (size_t i = 0; i < len; i++) {
        const unsigned char c = (unsigned char)in[i];
        const char *esc = NULL;
        switch (c) {
        case '"':
            esc = "\\\"";
            break;
        case '\\':
            esc = "\\\\";
            break;
        case '\b':
            esc = "\\b";
            break;
        case '\f':
            esc = "\\f";
            break;
        case '\n':
            esc = "\\n";
            break;
        case '\r':
            esc = "\\r";
            break;
        case '\t':
            esc = "\\t";
            break;
        default:
            break;
        }

        if (esc != NULL) {
            if (o + 2u >= out_size) {
                return TG_ERR_TOOBIG;
            }
            out[o++] = esc[0];
            out[o++] = esc[1];
            continue;
        }
        if (c < 0x20u) {
            if (o + 6u >= out_size) {
                return TG_ERR_TOOBIG;
            }
            out[o++] = '\\';
            out[o++] = 'u';
            out[o++] = '0';
            out[o++] = '0';
            out[o++] = HEX[(c >> 4) & 0x0Fu];
            out[o++] = HEX[c & 0x0Fu];
            continue;
        }
        if (o + 1u >= out_size) {
            return TG_ERR_TOOBIG;
        }
        out[o++] = (char)c;
    }

    if (o + 2u > out_size) {
        return TG_ERR_TOOBIG;
    }
    out[o++] = '"';
    out[o] = '\0';
    return TG_OK;
}

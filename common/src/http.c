/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/http.h"

#include <string.h>

#include "tgpwa/util.h"

static unsigned char lower(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c - 'A' + 'a') : c;
}

static bool ascii_ieq(tg_str_t s, const char *lit)
{
    const size_t lit_len = strlen(lit);
    if (s.len != lit_len) {
        return false;
    }
    for (size_t i = 0; i < s.len; i++) {
        if (lower(s.data[i]) != lower((unsigned char)lit[i])) {
            return false;
        }
    }
    return true;
}

static bool is_token_char(unsigned char c)
{
    if (c >= 'a' && c <= 'z') {
        return true;
    }
    if (c >= 'A' && c <= 'Z') {
        return true;
    }
    if (c >= '0' && c <= '9') {
        return true;
    }
    switch (c) {
    case '!':
    case '#':
    case '$':
    case '%':
    case '&':
    case '\'':
    case '*':
    case '+':
    case '-':
    case '.':
    case '^':
    case '_':
    case '`':
    case '|':
    case '~':
        return true;
    default:
        return false;
    }
}

static tg_str_t trim_ows(tg_str_t s)
{
    while (s.len > 0 && (s.data[0] == ' ' || s.data[0] == '\t')) {
        s.data++;
        s.len--;
    }
    while (s.len > 0 && (s.data[s.len - 1] == ' ' || s.data[s.len - 1] == '\t')) {
        s.len--;
    }
    return s;
}

static tg_http_method_t parse_method(tg_str_t raw)
{
    if (ascii_ieq(raw, "GET")) {
        return TG_HTTP_METHOD_GET;
    }
    if (ascii_ieq(raw, "POST")) {
        return TG_HTTP_METHOD_POST;
    }
    if (ascii_ieq(raw, "HEAD")) {
        return TG_HTTP_METHOD_HEAD;
    }
    if (ascii_ieq(raw, "OPTIONS")) {
        return TG_HTTP_METHOD_OPTIONS;
    }
    return TG_HTTP_METHOD_OTHER;
}

/* Разбирает "Name: value" внутри одной строки без CRLF. */
static bool parse_header_line(tg_http_request_t *req, tg_str_t line)
{
    if (line.len == 0) {
        return false;
    }
    /* obs-fold (продолжение строки) запрещён. */
    if (line.data[0] == ' ' || line.data[0] == '\t') {
        return false;
    }

    size_t colon = 0;
    while (colon < line.len && line.data[colon] != ':') {
        colon++;
    }
    if (colon == 0 || colon == line.len) {
        return false;
    }

    tg_str_t name = { line.data, colon };
    if (!is_token_char(name.data[0])) {
        return false;
    }
    for (size_t i = 0; i < name.len; i++) {
        if (!is_token_char(name.data[i])) {
            return false;
        }
    }

    tg_str_t value = trim_ows((tg_str_t){ line.data + colon + 1, line.len - colon - 1 });
    for (size_t i = 0; i < value.len; i++) {
        const unsigned char c = value.data[i];
        if (c < 0x20u && c != (unsigned char)'\t') {
            return false;
        }
        if (c == 0x7fu) {
            return false;
        }
    }

    if (req->header_count >= TG_HTTP_MAX_HEADERS) {
        return false;
    }
    req->headers[req->header_count].name = name;
    req->headers[req->header_count].value = value;
    req->header_count++;
    return true;
}

tg_http_parse_result_t tg_http_parse_request(tg_http_request_t *req, const char *buf, size_t len,
                                             size_t *consumed)
{
    if (req == NULL || buf == NULL || consumed == NULL) {
        return TG_HTTP_PARSE_ERROR;
    }
    memset(req, 0, sizeof(*req));

    const char *head_end = memmem(buf, len, "\r\n\r\n", 4);
    if (head_end == NULL) {
        /* Незавершённые заголовки не должны расти бесконечно. */
        return (len > TG_MAX_HTTP_HEADER_BYTES) ? TG_HTTP_PARSE_ERROR : TG_HTTP_PARSE_INCOMPLETE;
    }

    const size_t head_len = (size_t)(head_end - buf);
    if (head_len > TG_MAX_HTTP_HEADER_BYTES) {
        return TG_HTTP_PARSE_ERROR;
    }
    req->header_bytes = head_len + 4u;

    /* --- request line --- */
    const char *first_crlf = memmem(buf, head_len, "\r\n", 2);
    const size_t line_len = (first_crlf != NULL) ? (size_t)(first_crlf - buf) : head_len;
    if (line_len == 0 || line_len > 256) {
        return TG_HTTP_PARSE_ERROR;
    }

    size_t sp1 = 0;
    while (sp1 < line_len && buf[sp1] != ' ') {
        sp1++;
    }
    size_t sp2 = (sp1 < line_len) ? sp1 + 1u : line_len;
    while (sp2 < line_len && buf[sp2] != ' ') {
        sp2++;
    }
    if (sp1 == 0 || sp1 >= line_len || sp2 >= line_len) {
        return TG_HTTP_PARSE_ERROR;
    }
    /* Ровно два пробела в request line. */
    if (memchr(buf + sp2 + 1u, ' ', line_len - sp2 - 1u) != NULL) {
        return TG_HTTP_PARSE_ERROR;
    }

    req->method_raw = (tg_str_t){ (const uint8_t *)buf, sp1 };
    if (req->method_raw.len > TG_HTTP_MAX_METHOD_LEN) {
        return TG_HTTP_PARSE_ERROR;
    }
    req->method = parse_method(req->method_raw);

    req->target = (tg_str_t){ (const uint8_t *)buf + sp1 + 1u, sp2 - sp1 - 1u };
    if (req->target.len == 0 || req->target.data[0] != (uint8_t)'/') {
        return TG_HTTP_PARSE_ERROR; /* origin-form обязателен */
    }

    tg_str_t version = { (const uint8_t *)buf + sp2 + 1u, line_len - sp2 - 1u };
    if (version.len != 8 || memcmp(version.data, "HTTP/1.", 7) != 0) {
        return TG_HTTP_PARSE_ERROR;
    }
    if (version.data[7] == (uint8_t)'1') {
        req->version_minor = 1;
    } else if (version.data[7] == (uint8_t)'0') {
        req->version_minor = 0;
    } else {
        return TG_HTTP_PARSE_ERROR;
    }

    /* path / query */
    size_t qmark = req->target.len;
    for (size_t i = 0; i < req->target.len; i++) {
        if (req->target.data[i] == (uint8_t)'?') {
            qmark = i;
            break;
        }
    }
    req->path = (tg_str_t){ req->target.data, qmark };
    req->query = (qmark < req->target.len)
                     ? (tg_str_t){ req->target.data + qmark + 1u, req->target.len - qmark - 1u }
                     : (tg_str_t){ NULL, 0 };

    if (!tg_path_is_safe(req->path)) {
        return TG_HTTP_PARSE_ERROR;
    }

    /* --- headers --- */
    size_t pos = (first_crlf != NULL) ? line_len + 2u : line_len;
    while (pos < head_len) {
        const char *line_start = buf + pos;
        const char *crlf = memmem(line_start, head_len - pos, "\r\n", 2);
        const size_t this_len = (crlf != NULL) ? (size_t)(crlf - line_start) : (head_len - pos);
        if (!parse_header_line(req, (tg_str_t){ (const uint8_t *)line_start, this_len })) {
            return TG_HTTP_PARSE_ERROR;
        }
        pos += this_len + ((crlf != NULL) ? 2u : 0u);
    }

    /* --- семантика заголовков --- */
    tg_str_t value;
    if (tg_http_header_get(req, "transfer-encoding", &value)) {
        if (!ascii_ieq(trim_ows(value), "identity")) {
            return TG_HTTP_PARSE_ERROR; /* chunked тела не поддерживаем */
        }
    }

    if (tg_http_header_get(req, "content-length", &value)) {
        uint64_t parsed = 0;
        if (!tg_parse_u64(trim_ows(value), &parsed) || parsed > (uint64_t)SIZE_MAX) {
            return TG_HTTP_PARSE_ERROR;
        }
        req->content_length = (size_t)parsed;
        req->has_content_length = true;
    }

    req->keep_alive = (req->version_minor >= 1);
    if (tg_http_header_has_token(req, "connection", "close")) {
        req->keep_alive = false;
    } else if (tg_http_header_has_token(req, "connection", "keep-alive")) {
        req->keep_alive = true;
    }

    *consumed = head_len + 4u;
    return TG_HTTP_PARSE_DONE;
}

bool tg_http_header_get(const tg_http_request_t *req, const char *name, tg_str_t *out)
{
    if (req == NULL || name == NULL) {
        return false;
    }
    for (size_t i = 0; i < req->header_count; i++) {
        if (ascii_ieq(req->headers[i].name, name)) {
            if (out != NULL) {
                *out = req->headers[i].value;
            }
            return true;
        }
    }
    return false;
}

bool tg_http_header_has_token(const tg_http_request_t *req, const char *name, const char *token)
{
    if (name == NULL || token == NULL) {
        return false;
    }
    for (size_t i = 0; i < req->header_count; i++) {
        if (!ascii_ieq(req->headers[i].name, name)) {
            continue;
        }
        const tg_str_t value = req->headers[i].value;
        size_t start = 0;
        while (start <= value.len) {
            size_t end = start;
            while (end < value.len && value.data[end] != (uint8_t)',') {
                end++;
            }
            const tg_str_t part = trim_ows((tg_str_t){ value.data + start, end - start });
            if (ascii_ieq(part, token)) {
                return true;
            }
            if (end >= value.len) {
                break;
            }
            start = end + 1u;
        }
    }
    return false;
}

bool tg_http_request_is_websocket_upgrade(const tg_http_request_t *req)
{
    return tg_http_header_has_token(req, "upgrade", "websocket") &&
           tg_http_header_has_token(req, "connection", "upgrade");
}

const char *tg_http_status_reason(int code)
{
    switch (code) {
    case 101:
        return "Switching Protocols";
    case 200:
        return "OK";
    case 204:
        return "No Content";
    case 206:
        return "Partial Content";
    case 301:
        return "Moved Permanently";
    case 304:
        return "Not Modified";
    case 400:
        return "Bad Request";
    case 401:
        return "Unauthorized";
    case 403:
        return "Forbidden";
    case 404:
        return "Not Found";
    case 405:
        return "Method Not Allowed";
    case 409:
        return "Conflict";
    case 413:
        return "Payload Too Large";
    case 415:
        return "Unsupported Media Type";
    case 416:
        return "Range Not Satisfiable";
    case 426:
        return "Upgrade Required";
    case 429:
        return "Too Many Requests";
    case 500:
        return "Internal Server Error";
    case 503:
        return "Service Unavailable";
    default:
        return "Unknown";
    }
}

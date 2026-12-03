/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tgpwa/http.h"
#include "tgpwa/log.h"

static int g_failures;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            g_failures++;                                                                          \
        }                                                                                          \
    } while (0)

static tg_http_parse_result_t parse(tg_http_request_t *req, const char *raw, size_t *consumed)
{
    return tg_http_parse_request(req, raw, strlen(raw), consumed);
}

static void test_simple_get(void)
{
    static const char raw[] = "GET /api/session?x=1&y=2 HTTP/1.1\r\n"
                              "Host: example.com\r\n"
                              "Cookie: sid=abc\r\n"
                              "\r\n";

    tg_http_request_t req;
    size_t consumed = 0;
    CHECK(parse(&req, raw, &consumed) == TG_HTTP_PARSE_DONE);
    CHECK(consumed == sizeof(raw) - 1);
    CHECK(req.method == TG_HTTP_METHOD_GET);
    CHECK(req.version_minor == 1);
    CHECK(req.keep_alive);
    CHECK(req.header_count == 2);
    CHECK(req.content_length == 0 && !req.has_content_length);

    CHECK(req.path.len == 12 && memcmp(req.path.data, "/api/session", 12) == 0);
    CHECK(req.query.len == 7 && memcmp(req.query.data, "x=1&y=2", 7) == 0);

    tg_str_t value;
    CHECK(tg_http_header_get(&req, "host", &value) && value.len == 11);
    CHECK(tg_http_header_get(&req, "HOST", &value));
    CHECK(tg_http_header_get(&req, "Cookie", &value));
    CHECK(!tg_http_header_get(&req, "x-missing", &value));

    CHECK(!tg_http_request_is_websocket_upgrade(&req));
}

static void test_no_query(void)
{
    static const char raw[] = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    tg_http_request_t req;
    size_t consumed = 0;
    CHECK(parse(&req, raw, &consumed) == TG_HTTP_PARSE_DONE);
    CHECK(req.path.len == 1);
    CHECK(req.query.len == 0);
}

static void test_post_with_body(void)
{
    static const char raw[] = "POST /api/login HTTP/1.1\r\n"
                              "Content-Length: 26\r\n"
                              "Content-Type: application/json\r\n"
                              "\r\n"
                              "{\"password\":\"0123456789\"}\n";

    tg_http_request_t req;
    size_t consumed = 0;
    CHECK(parse(&req, raw, &consumed) == TG_HTTP_PARSE_DONE);
    CHECK(req.method == TG_HTTP_METHOD_POST);
    CHECK(req.has_content_length);
    CHECK(req.content_length == 26);
    /* consumed указывает на начало тела. */
    CHECK(consumed == strlen(raw) - 26);
}

static void test_connection_close(void)
{
    static const char raw[] = "GET /x HTTP/1.1\r\nConnection: keep-alive, close\r\n\r\n";
    tg_http_request_t req;
    size_t consumed = 0;
    CHECK(parse(&req, raw, &consumed) == TG_HTTP_PARSE_DONE);
    CHECK(!req.keep_alive);

    static const char raw10[] = "GET /x HTTP/1.0\r\n\r\n";
    CHECK(parse(&req, raw10, &consumed) == TG_HTTP_PARSE_DONE);
    CHECK(!req.keep_alive);
}

static void test_websocket_upgrade(void)
{
    static const char raw[] = "GET /ws HTTP/1.1\r\n"
                              "Host: example.com\r\n"
                              "Upgrade: websocket\r\n"
                              "Connection: Upgrade\r\n"
                              "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                              "Sec-WebSocket-Version: 13\r\n"
                              "Origin: https://example.com\r\n"
                              "\r\n";

    tg_http_request_t req;
    size_t consumed = 0;
    CHECK(parse(&req, raw, &consumed) == TG_HTTP_PARSE_DONE);
    CHECK(tg_http_request_is_websocket_upgrade(&req));

    tg_str_t value;
    CHECK(tg_http_header_get(&req, "sec-websocket-key", &value) && value.len == 24);
    CHECK(tg_http_header_has_token(&req, "connection", "upgrade"));
    CHECK(!tg_http_header_has_token(&req, "connection", "close"));
}

static void test_rejects(void)
{
    tg_http_request_t req;
    size_t consumed = 0;

    /* path traversal */
    CHECK(parse(&req, "GET /../etc/passwd HTTP/1.1\r\n\r\n", &consumed) == TG_HTTP_PARSE_ERROR);
    CHECK(parse(&req, "GET /a/%2e%2e/b HTTP/1.1\r\n\r\n", &consumed) == TG_HTTP_PARSE_ERROR);
    CHECK(parse(&req, "GET /a//b HTTP/1.1\r\n\r\n", &consumed) == TG_HTTP_PARSE_ERROR);

    /* absolute-form и мусор вместо target */
    CHECK(parse(&req, "GET http://evil/ HTTP/1.1\r\n\r\n", &consumed) == TG_HTTP_PARSE_ERROR);

    /* obs-fold */
    CHECK(parse(&req, "GET / HTTP/1.1\r\nX-A: 1\r\n bad\r\n\r\n", &consumed) ==
          TG_HTTP_PARSE_ERROR);

    /* header без двоеточия */
    CHECK(parse(&req, "GET / HTTP/1.1\r\nBrokenHeader\r\n\r\n", &consumed) == TG_HTTP_PARSE_ERROR);

    /* недопустимая версия */
    CHECK(parse(&req, "GET / HTTP/2.0\r\n\r\n", &consumed) == TG_HTTP_PARSE_ERROR);
    CHECK(parse(&req, "GET / FTP/1.1\r\n\r\n", &consumed) == TG_HTTP_PARSE_ERROR);

    /* лишние пробелы в request line */
    CHECK(parse(&req, "GET  / HTTP/1.1\r\n\r\n", &consumed) == TG_HTTP_PARSE_ERROR);

    /* chunked тело не поддерживается */
    CHECK(parse(&req, "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n", &consumed) ==
          TG_HTTP_PARSE_ERROR);

    /* кривой Content-Length */
    CHECK(parse(&req, "POST / HTTP/1.1\r\nContent-Length: 12x\r\n\r\n", &consumed) ==
          TG_HTTP_PARSE_ERROR);

    /* управляющий символ в значении */
    CHECK(parse(&req,
                "GET / HTTP/1.1\r\nX-A: a\x01"
                "b\r\n\r\n",
                &consumed) == TG_HTTP_PARSE_ERROR);

    /* слишком длинный request line */
    char long_line[300];
    memset(long_line, 'a', sizeof(long_line) - 1);
    long_line[sizeof(long_line) - 1] = '\0';
    char raw[400];
    (void)snprintf(raw, sizeof(raw), "GET /%s HTTP/1.1\r\n\r\n", long_line);
    CHECK(parse(&req, raw, &consumed) == TG_HTTP_PARSE_ERROR);
}

static void test_incomplete_and_limits(void)
{
    tg_http_request_t req;
    size_t consumed = 0;

    CHECK(parse(&req, "GET / HTTP/1.1\r\nHost: x\r\n", &consumed) == TG_HTTP_PARSE_INCOMPLETE);
    CHECK(parse(&req, "", &consumed) == TG_HTTP_PARSE_INCOMPLETE);

    /* больше 8 КБ без завершения заголовков — немедленная ошибка */
    const size_t big = TG_MAX_HTTP_HEADER_BYTES + 16u;
    char *buf = malloc(big + 1u);
    CHECK(buf != NULL);
    if (buf != NULL) {
        memset(buf, 'a', big);
        buf[big] = '\0';
        CHECK(tg_http_parse_request(&req, buf, big, &consumed) == TG_HTTP_PARSE_ERROR);
        free(buf);
    }

    /* 33 заголовка — ошибка, 32 — успех */
    char headers[4096];
    size_t off = (size_t)snprintf(headers, sizeof(headers), "GET / HTTP/1.1\r\n");
    for (int i = 0; i < 32; i++) {
        off += (size_t)snprintf(headers + off, sizeof(headers) - off, "X-H%d: v\r\n", i);
    }
    off += (size_t)snprintf(headers + off, sizeof(headers) - off, "\r\n");
    CHECK(tg_http_parse_request(&req, headers, off, &consumed) == TG_HTTP_PARSE_DONE);
    CHECK(req.header_count == 32);

    off = (size_t)snprintf(headers, sizeof(headers), "GET / HTTP/1.1\r\n");
    for (int i = 0; i < 33; i++) {
        off += (size_t)snprintf(headers + off, sizeof(headers) - off, "X-H%d: v\r\n", i);
    }
    off += (size_t)snprintf(headers + off, sizeof(headers) - off, "\r\n");
    CHECK(tg_http_parse_request(&req, headers, off, &consumed) == TG_HTTP_PARSE_ERROR);
}

static void test_status_reason(void)
{
    CHECK(strcmp(tg_http_status_reason(206), "Partial Content") == 0);
    CHECK(strcmp(tg_http_status_reason(429), "Too Many Requests") == 0);
    CHECK(strcmp(tg_http_status_reason(999), "Unknown") == 0);
}

int main(void)
{
    tg_log_set_level(TG_LOG_LEVEL_ERROR);

    test_simple_get();
    test_no_query();
    test_post_with_body();
    test_connection_close();
    test_websocket_upgrade();
    test_rejects();
    test_incomplete_and_limits();
    test_status_reason();

    if (g_failures != 0) {
        (void)fprintf(stderr, "%d failure(s)\n", g_failures);
        return EXIT_FAILURE;
    }
    (void)printf("all http tests passed\n");
    return EXIT_SUCCESS;
}

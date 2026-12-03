/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_HTTP_H
#define TGPWA_HTTP_H

#include "tgpwa/common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TG_HTTP_MAX_HEADERS 32u
#define TG_HTTP_MAX_METHOD_LEN 16u

typedef enum {
    TG_HTTP_METHOD_GET = 0,
    TG_HTTP_METHOD_POST,
    TG_HTTP_METHOD_HEAD,
    TG_HTTP_METHOD_OPTIONS,
    TG_HTTP_METHOD_OTHER
} tg_http_method_t;

typedef struct {
    tg_str_t name;
    tg_str_t value;
} tg_http_header_t;

/* Поля указывают внутрь буфера, переданного в tg_http_parse_request():
 * буфер должен жить, пока используется структура. Копий нет. */
typedef struct {
    tg_http_method_t method;
    tg_str_t method_raw;
    tg_str_t target; /* как пришло: /path?query */
    tg_str_t path;   /* без query */
    tg_str_t query;  /* без '?', может быть пустым */
    tg_str_t body;   /* заполняется транспортным слоем, парсер его не трогает */
    int version_minor; /* 0 для HTTP/1.0, 1 для HTTP/1.1 */
    tg_http_header_t headers[TG_HTTP_MAX_HEADERS];
    size_t header_count;
    size_t header_bytes;
    size_t content_length;
    bool has_content_length;
    bool keep_alive;
} tg_http_request_t;

typedef enum {
    TG_HTTP_PARSE_INCOMPLETE = 0,
    TG_HTTP_PARSE_DONE,
    TG_HTTP_PARSE_ERROR
} tg_http_parse_result_t;

/* Инкрементальный разбор заголовков запроса.
 * consumed заполняется только при TG_HTTP_PARSE_DONE и указывает на первый
 * байт тела (или на длину заголовков, если тела нет).
 * Возвращает ERROR при превышении лимитов, неверном синтаксисе,
 * obs-fold, Transfer-Encoding или небезопасном target. */
tg_http_parse_result_t tg_http_parse_request(tg_http_request_t *req, const char *buf, size_t len,
                                             size_t *consumed);

/* Поиск заголовка без учёта регистра имени. Возвращает false, если нет. */
bool tg_http_header_get(const tg_http_request_t *req, const char *name, tg_str_t *out);

/* Проверка, содержит ли значение заголовка указанный токен (без учёта регистра),
 * разделённый запятыми. Например Connection: keep-alive, Upgrade. */
bool tg_http_header_has_token(const tg_http_request_t *req, const char *name, const char *token);

bool tg_http_request_is_websocket_upgrade(const tg_http_request_t *req);

/* Причина по коду статуса; для неизвестных — "Unknown". */
const char *tg_http_status_reason(int code);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_HTTP_H */

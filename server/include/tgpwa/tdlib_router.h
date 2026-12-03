/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_TDLIB_ROUTER_H
#define TGPWA_TDLIB_ROUTER_H

#include "tgpwa/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* JSON-роутер PWA ↔ TDLib.
 *
 * Проверяет запрос клиента ({ "id": N, "method": "...", "params": {...} })
 * до вызова TDLib: allowlist методов, лимиты классов login/send/join/search,
 * отсутствие подмены @extra. Готовит запрос для TDLib и оборачивает ответы
 * TDLib обратно в формат протокола приложения. */

#define TG_TDLIB_METHOD_MAX 64u
#define TG_TDLIB_ERROR_MAX 32u

typedef struct {
    bool allowed;
    uint64_t id;
    char method[TG_TDLIB_METHOD_MAX];
    int error_code;          /* 0 — запрос разрешён */
    const char *error;       /* статическая строка кода ошибки */
    uint32_t retry_after_ms; /* для 429 */
} tg_tdlib_decision_t;

typedef struct tg_tdlib_router tg_tdlib_router_t;

/* own_api_id == true: технические лимиты (кроме allowlist и размера) сняты —
 * инстанс работает на собственном api_id/api_hash. */
tg_tdlib_router_t *tg_tdlib_router_create(bool own_api_id);
void tg_tdlib_router_destroy(tg_tdlib_router_t *router);

/* Разбирает запрос и применяет allowlist/лимиты. Возвращает decision->allowed.
 * При отказе decision заполнена id/method (если их удалось прочитать) и
 * error_code/error/retry_after_ms. */
bool tg_tdlib_router_check(tg_tdlib_router_t *router, const char *json, size_t len, uint64_t now_ms,
                           tg_tdlib_decision_t *decision);

/* Собирает запрос для TDLib: { "@extra": "<id>", ... }. Отвергает запрос,
 * в котором уже есть @extra (TG_ERR_FORMAT). */
tg_status_t tg_tdlib_router_prepare(const tg_tdlib_decision_t *decision, const char *json,
                                    size_t len, char *out, size_t out_size, size_t *out_len);

/* Оборачивает ответ TDLib: с @extra — { "id": N, "ok": true|false, ... },
 * без @extra — { "event": "<@type>", "data": <json> }. */
tg_status_t tg_tdlib_router_wrap(const char *json, size_t len, char *out, size_t out_size,
                                 size_t *out_len);

/* Извлекает @extra ответа TDLib (id запроса клиента). false — @extra нет или
 * он не является положительным числом. */
bool tg_tdlib_router_response_id(const char *json, size_t len, uint64_t *id);

/* Извлекает id из запроса клиента (для ответа об ошибке до вызова TDLib). */
bool tg_tdlib_router_request_id(const char *json, size_t len, uint64_t *id);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_TDLIB_ROUTER_H */

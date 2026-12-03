/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/tdlib_router.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tgpwa/json.h"
#include "tgpwa/ratelimit.h"

#define TG_RL_DAY_MS (24u * 60u * 60u * 1000u)

#define LOGIN_BURST 2.0
#define LOGIN_WINDOW_MS 300000.0
#define LOGIN_DAILY_LIMIT 5u

#define SEND_BURST 30.0
#define SEND_WINDOW_MS 60000.0

#define JOIN_BURST 10.0
#define JOIN_WINDOW_MS 3600000.0

#define SEARCH_BURST 1.0
#define SEARCH_WINDOW_MS 5000.0

#define TG_TYPE_MAX 128u
#define TG_MESSAGE_MAX 256u
#define TG_ESCAPED_MAX 1024u

typedef enum {
    CLS_NONE = 0,
    CLS_LOGIN,
    CLS_SEND,
    CLS_JOIN,
    CLS_SEARCH
} method_class_t;

struct tg_tdlib_router {
    bool own_api_id;
    tg_rl_bucket_t login;
    tg_rl_daily_t login_daily;
    tg_rl_bucket_t send;
    tg_rl_bucket_t join;
    tg_rl_bucket_t search;
};

/* ------------------------------------------------------------------------- */
/* Allowlist                                                                 */
/* ------------------------------------------------------------------------- */

static const char *const k_allowed_methods[] = {
    "sendMessage",
    "editMessageText",
    "deleteMessages",
    "getChats",
    "getChat",
    "getChatHistory",
    "getMessage",
    "getMessageLink",
    "downloadFile",
    "cancelDownloadFile",
    "getFile",
    "viewMessages",
    "openChat",
    "closeChat",
    "getMe",
    "getUser",
    "setAuthenticationPhoneNumber",
    "checkAuthenticationCode",
    "checkAuthenticationPassword",
    "resendAuthenticationCode",
    "getAuthorizationState",
    "setTdlibParameters",
    "getChatFolders",
    "getChatFolder",
    "getUserFullInfo",
    "sendChatAction",
    "getRemoteFile",
    "searchChatMessages",
    "getChatNotificationSettings",
    "setChatNotificationSettings",
};

static bool method_allowed(const char *method)
{
    for (size_t i = 0; i < TG_ARRAY_LEN(k_allowed_methods); i++) {
        if (strcmp(method, k_allowed_methods[i]) == 0) {
            return true;
        }
    }
    return false;
}

static method_class_t method_class(const char *method)
{
    if (strcmp(method, "setAuthenticationPhoneNumber") == 0 ||
        strcmp(method, "resendAuthenticationCode") == 0) {
        return CLS_LOGIN;
    }
    if (strcmp(method, "sendMessage") == 0 || strcmp(method, "editMessageText") == 0) {
        return CLS_SEND;
    }
    if (strcmp(method, "joinChat") == 0 || strcmp(method, "joinChatByInviteLink") == 0) {
        return CLS_JOIN;
    }
    if (strcmp(method, "searchChatMessages") == 0 || strcmp(method, "getChatHistory") == 0) {
        return CLS_SEARCH;
    }
    return CLS_NONE;
}

/* ------------------------------------------------------------------------- */
/* Лёгкий сканер верхнего уровня                                             */
/* ------------------------------------------------------------------------- */

typedef enum {
    SCAN_OK = 0,
    SCAN_NOTFOUND,
    SCAN_ERROR
} scan_result_t;

typedef struct {
    bool found;
    bool is_string;
    tg_str_t value; /* для строки — содержимое без кавычек, иначе лексема целиком */
} scan_member_t;

static const char *skip_ws(const char *p, const char *end)
{
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) {
        p++;
    }
    return p;
}

static const char *skip_string(const char *p, const char *end)
{
    if (p >= end || *p != '"') {
        return NULL;
    }
    p++;
    while (p < end) {
        const unsigned char c = (unsigned char)*p;
        if (c == '\\') {
            if (p + 1 >= end) {
                return NULL;
            }
            p += 2;
            continue;
        }
        if (c == '"') {
            return p + 1;
        }
        if (c < 0x20u) {
            return NULL;
        }
        p++;
    }
    return NULL;
}

static const char *skip_value(const char *p, const char *end)
{
    p = skip_ws(p, end);
    if (p >= end) {
        return NULL;
    }
    if (*p == '"') {
        return skip_string(p, end);
    }
    if (*p == '{' || *p == '[') {
        int depth = 0;
        while (p < end) {
            if (*p == '"') {
                p = skip_string(p, end);
                if (p == NULL) {
                    return NULL;
                }
                continue;
            }
            if (*p == '{' || *p == '[') {
                depth++;
            } else if (*p == '}' || *p == ']') {
                depth--;
                if (depth == 0) {
                    return p + 1;
                }
                if (depth < 0) {
                    return NULL;
                }
            }
            p++;
        }
        return NULL;
    }
    const char *start = p;
    while (p < end && *p != ',' && *p != '}' && *p != ']' && *p != ' ' && *p != '\t' &&
           *p != '\r' && *p != '\n') {
        p++;
    }
    return (p > start) ? p : NULL;
}

/* Проверяет, что документ — ровно один JSON-объект, и возвращает позиции
 * открывающей и закрывающей скобок. */
static bool object_bounds(const char *json, size_t len, size_t *open_pos, size_t *close_pos)
{
    const char *end = json + len;
    const char *p = skip_ws(json, end);
    if (p >= end || *p != '{') {
        return false;
    }
    const char *start = p;
    int depth = 0;
    while (p < end) {
        if (*p == '"') {
            p = skip_string(p, end);
            if (p == NULL) {
                return false;
            }
            continue;
        }
        if (*p == '{' || *p == '[') {
            depth++;
        } else if (*p == '}' || *p == ']') {
            depth--;
            if (depth == 0) {
                if (*p != '}') {
                    return false;
                }
                if (skip_ws(p + 1, end) != end) {
                    return false;
                }
                *open_pos = (size_t)(start - json);
                *close_pos = (size_t)(p - json);
                return true;
            }
            if (depth < 0) {
                return false;
            }
        }
        p++;
    }
    return false;
}

static scan_result_t scan_member(const char *json, size_t len, const char *key,
                                 scan_member_t *out)
{
    size_t open = 0;
    size_t close = 0;
    if (!object_bounds(json, len, &open, &close)) {
        return SCAN_ERROR;
    }
    const char *p = json + open + 1;
    const char *end = json + close; /* указывает на '}' */
    for (;;) {
        p = skip_ws(p, end);
        if (p == end) {
            return out->found ? SCAN_OK : SCAN_NOTFOUND;
        }
        if (p > end) {
            return SCAN_ERROR;
        }
        const char *key_start = p;
        const char *key_end = skip_string(p, end);
        if (key_end == NULL) {
            return SCAN_ERROR;
        }
        const tg_str_t name = tg_str_n(key_start + 1, (size_t)(key_end - key_start - 2));
        p = skip_ws(key_end, end);
        if (p >= end || *p != ':') {
            return SCAN_ERROR;
        }
        p = skip_ws(p + 1, end);
        const char *value_start = p;
        const char *value_end = skip_value(p, end);
        if (value_end == NULL) {
            return SCAN_ERROR;
        }
        if (name.len == strlen(key) && memcmp(name.data, key, name.len) == 0) {
            if (out->found) {
                return SCAN_ERROR; /* дубликаты запрещены */
            }
            out->found = true;
            out->is_string = (*value_start == '"');
            if (out->is_string) {
                out->value = tg_str_n(value_start + 1, (size_t)(value_end - value_start - 2));
            } else {
                out->value = tg_str_n(value_start, (size_t)(value_end - value_start));
            }
        }
        p = skip_ws(value_end, end);
        if (p == end) {
            continue; /* следующий шаг увидит закрывающую скобку */
        }
        if (*p == ',') {
            p++;
            continue;
        }
        return SCAN_ERROR;
    }
}

static bool parse_u64_raw(tg_str_t raw, uint64_t *out)
{
    if (raw.len == 0 || out == NULL) {
        return false;
    }
    uint64_t value = 0;
    for (size_t i = 0; i < raw.len; i++) {
        if (raw.data[i] < '0' || raw.data[i] > '9') {
            return false;
        }
        const uint64_t digit = (uint64_t)(raw.data[i] - '0');
        if (value > (UINT64_MAX - digit) / 10u) {
            return false;
        }
        value = value * 10u + digit;
    }
    *out = value;
    return true;
}

static bool member_u64(const char *json, size_t len, const char *key, uint64_t *out)
{
    scan_member_t member;
    memset(&member, 0, sizeof(member));
    if (scan_member(json, len, key, &member) != SCAN_OK || member.is_string) {
        return false;
    }
    return parse_u64_raw(member.value, out);
}

/* ------------------------------------------------------------------------- */
/* Лимиты                                                                    */
/* ------------------------------------------------------------------------- */

static bool consume_bucket(tg_rl_bucket_t *bucket, uint64_t now_ms,
                           tg_tdlib_decision_t *decision)
{
    if (tg_rl_try_consume(bucket, 1.0, now_ms)) {
        return true;
    }
    const uint64_t wait = tg_rl_retry_after_ms(bucket, 1.0, now_ms);
    decision->retry_after_ms = (wait > UINT32_MAX) ? UINT32_MAX : (uint32_t)wait;
    return false;
}

static bool consume_daily(tg_rl_daily_t *daily, uint64_t now_ms, tg_tdlib_decision_t *decision)
{
    if (tg_rl_daily_consume(daily, now_ms)) {
        return true;
    }
    uint64_t wait = TG_RL_DAY_MS;
    if (now_ms >= daily->window_start_ms) {
        const uint64_t elapsed = now_ms - daily->window_start_ms;
        if (elapsed < TG_RL_DAY_MS) {
            wait = TG_RL_DAY_MS - elapsed;
        } else {
            wait = 0;
        }
    }
    decision->retry_after_ms = (wait > UINT32_MAX) ? UINT32_MAX : (uint32_t)wait;
    return false;
}

static bool apply_limits(tg_tdlib_router_t *router, method_class_t cls, uint64_t now_ms,
                         tg_tdlib_decision_t *decision)
{
    if (router->own_api_id || cls == CLS_NONE) {
        return true;
    }
    switch (cls) {
    case CLS_LOGIN:
        if (tg_rl_daily_remaining(&router->login_daily, now_ms) == 0) {
            return consume_daily(&router->login_daily, now_ms, decision);
        }
        if (!consume_bucket(&router->login, now_ms, decision)) {
            return false;
        }
        return consume_daily(&router->login_daily, now_ms, decision);
    case CLS_SEND:
        return consume_bucket(&router->send, now_ms, decision);
    case CLS_JOIN:
        return consume_bucket(&router->join, now_ms, decision);
    case CLS_SEARCH:
        return consume_bucket(&router->search, now_ms, decision);
    case CLS_NONE:
    default:
        return true;
    }
}

/* ------------------------------------------------------------------------- */
/* Публичный API                                                             */
/* ------------------------------------------------------------------------- */

tg_tdlib_router_t *tg_tdlib_router_create(bool own_api_id)
{
    tg_tdlib_router_t *router = calloc(1, sizeof(*router));
    if (router == NULL) {
        return NULL;
    }
    router->own_api_id = own_api_id;
    tg_rl_config_t cfg;
    cfg.capacity = LOGIN_BURST;
    cfg.refill_per_sec = LOGIN_BURST * 1000.0 / LOGIN_WINDOW_MS;
    tg_rl_init(&router->login, cfg, 0);
    tg_rl_daily_init(&router->login_daily, LOGIN_DAILY_LIMIT, 0);
    cfg.capacity = SEND_BURST;
    cfg.refill_per_sec = SEND_BURST * 1000.0 / SEND_WINDOW_MS;
    tg_rl_init(&router->send, cfg, 0);
    cfg.capacity = JOIN_BURST;
    cfg.refill_per_sec = JOIN_BURST * 1000.0 / JOIN_WINDOW_MS;
    tg_rl_init(&router->join, cfg, 0);
    cfg.capacity = SEARCH_BURST;
    cfg.refill_per_sec = SEARCH_BURST * 1000.0 / SEARCH_WINDOW_MS;
    tg_rl_init(&router->search, cfg, 0);
    return router;
}

void tg_tdlib_router_destroy(tg_tdlib_router_t *router)
{
    free(router);
}

static void deny(tg_tdlib_decision_t *decision, int code, const char *error)
{
    decision->allowed = false;
    decision->error_code = code;
    decision->error = error;
}

bool tg_tdlib_router_check(tg_tdlib_router_t *router, const char *json, size_t len,
                           uint64_t now_ms, tg_tdlib_decision_t *decision)
{
    if (decision == NULL) {
        return false;
    }
    memset(decision, 0, sizeof(*decision));
    if (router == NULL || json == NULL || len == 0) {
        deny(decision, 400, "bad_request");
        return false;
    }

    size_t open = 0;
    size_t close = 0;
    if (!object_bounds(json, len, &open, &close)) {
        deny(decision, 400, "bad_request");
        return false;
    }

    uint64_t id = 0;
    if (!member_u64(json, len, "id", &id) || id == 0) {
        deny(decision, 400, "bad_request");
        return false;
    }
    decision->id = id;

    scan_member_t method_member;
    memset(&method_member, 0, sizeof(method_member));
    if (scan_member(json, len, "method", &method_member) != SCAN_OK ||
        !method_member.is_string) {
        deny(decision, 400, "bad_request");
        return false;
    }
    size_t method_len = 0;
    if (tg_json_decode_string(method_member.value, decision->method, sizeof(decision->method),
                              &method_len) != TG_OK ||
        method_len == 0 || method_len >= sizeof(decision->method)) {
        deny(decision, 400, "bad_request");
        return false;
    }

    scan_member_t extra_member;
    memset(&extra_member, 0, sizeof(extra_member));
    if (scan_member(json, len, "@extra", &extra_member) == SCAN_ERROR) {
        deny(decision, 400, "bad_request");
        return false;
    }
    if (extra_member.found) {
        deny(decision, 400, "bad_request");
        return false;
    }

    scan_member_t params_member;
    memset(&params_member, 0, sizeof(params_member));
    if (scan_member(json, len, "params", &params_member) == SCAN_ERROR) {
        deny(decision, 400, "bad_request");
        return false;
    }
    if (params_member.found &&
        (params_member.is_string || params_member.value.len == 0 ||
         params_member.value.data[0] != '{')) {
        deny(decision, 400, "bad_request");
        return false;
    }

    if (!method_allowed(decision->method)) {
        deny(decision, 403, "method_not_allowed");
        return false;
    }

    if (!apply_limits(router, method_class(decision->method), now_ms, decision)) {
        deny(decision, 429, "rate_limited");
        return false;
    }

    decision->allowed = true;
    decision->error_code = 0;
    decision->error = NULL;
    return true;
}

tg_status_t tg_tdlib_router_prepare(const tg_tdlib_decision_t *decision, const char *json,
                                    size_t len, char *out, size_t out_size, size_t *out_len)
{
    if (decision == NULL || !decision->allowed || decision->id == 0 || json == NULL ||
        out == NULL || out_len == NULL || out_size == 0) {
        return TG_ERR_INVAL;
    }

    scan_member_t extra_member;
    memset(&extra_member, 0, sizeof(extra_member));
    if (scan_member(json, len, "@extra", &extra_member) == SCAN_ERROR || extra_member.found) {
        return TG_ERR_FORMAT;
    }

    char escaped_method[TG_TDLIB_METHOD_MAX * 6u + 2u];
    if (tg_json_escape(decision->method, strlen(decision->method), escaped_method,
                       sizeof(escaped_method)) != TG_OK) {
        return TG_ERR_FORMAT;
    }

    const int prefix = snprintf(out, out_size, "{\"@type\":%s,\"@extra\":\"%llu\"", escaped_method,
                                (unsigned long long)decision->id);
    if (prefix < 0 || (size_t)prefix >= out_size) {
        return TG_ERR_TOOBIG;
    }
    size_t used = (size_t)prefix;

    scan_member_t params_member;
    memset(&params_member, 0, sizeof(params_member));
    if (scan_member(json, len, "params", &params_member) == SCAN_ERROR) {
        return TG_ERR_FORMAT;
    }
    if (params_member.found) {
        if (params_member.is_string || params_member.value.len < 2 ||
            params_member.value.data[0] != '{' ||
            params_member.value.data[params_member.value.len - 1u] != '}') {
            return TG_ERR_FORMAT;
        }
        /* Запрещаем клиенту задавать служебные поля TDLib внутри params. */
        scan_member_t nested;
        memset(&nested, 0, sizeof(nested));
        if (scan_member((const char *)params_member.value.data, params_member.value.len, "@type",
                        &nested) == SCAN_ERROR ||
            nested.found) {
            return TG_ERR_FORMAT;
        }
        memset(&nested, 0, sizeof(nested));
        if (scan_member((const char *)params_member.value.data, params_member.value.len, "@extra",
                        &nested) == SCAN_ERROR ||
            nested.found) {
            return TG_ERR_FORMAT;
        }
        const size_t inner_len = params_member.value.len - 2u;
        if (inner_len > 0) {
            if (used + 1u + inner_len + 2u > out_size) {
                return TG_ERR_TOOBIG;
            }
            out[used++] = ',';
            memcpy(out + used, params_member.value.data + 1, inner_len);
            used += inner_len;
        }
    }
    if (used + 2u > out_size) {
        return TG_ERR_TOOBIG;
    }
    out[used++] = '}';
    out[used] = '\0';
    *out_len = used;
    return TG_OK;
}

static bool append_json(char *out, size_t out_size, size_t *used, const char *data, size_t len)
{
    if (*used + len + 2u > out_size) {
        return false;
    }
    memcpy(out + *used, data, len);
    *used += len;
    return true;
}

tg_status_t tg_tdlib_router_wrap(const char *json, size_t len, char *out, size_t out_size,
                                 size_t *out_len)
{
    if (json == NULL || out == NULL || out_len == NULL || out_size == 0) {
        return TG_ERR_INVAL;
    }

    scan_member_t type_member;
    memset(&type_member, 0, sizeof(type_member));
    if (scan_member(json, len, "@type", &type_member) != SCAN_OK || !type_member.is_string) {
        return TG_ERR_FORMAT;
    }
    char type[TG_TYPE_MAX];
    size_t type_len = 0;
    if (tg_json_decode_string(type_member.value, type, sizeof(type), &type_len) != TG_OK ||
        type_len == 0) {
        return TG_ERR_FORMAT;
    }

    scan_member_t extra_member;
    memset(&extra_member, 0, sizeof(extra_member));
    if (scan_member(json, len, "@extra", &extra_member) == SCAN_ERROR) {
        return TG_ERR_FORMAT;
    }

    uint64_t id = 0;
    if (extra_member.found) {
        char extra[32];
        size_t extra_len = 0;
        if (!extra_member.is_string ||
            tg_json_decode_string(extra_member.value, extra, sizeof(extra), &extra_len) != TG_OK) {
            return TG_ERR_FORMAT;
        }
        if (!parse_u64_raw(tg_str_n(extra, extra_len), &id) || id == 0) {
            return TG_ERR_FORMAT;
        }
    }

    size_t used = 0;
    if (extra_member.found) {
        if (strcmp(type, "error") == 0) {
            uint64_t code = 500;
            uint64_t parsed = 0;
            if (member_u64(json, len, "code", &parsed) && parsed > 0 && parsed <= 599) {
                code = parsed;
            }
            char message[TG_MESSAGE_MAX];
            size_t message_len = 0;
            scan_member_t msg_member;
            memset(&msg_member, 0, sizeof(msg_member));
            if (scan_member(json, len, "message", &msg_member) == SCAN_OK && msg_member.is_string &&
                tg_json_decode_string(msg_member.value, message, sizeof(message), &message_len) ==
                    TG_OK) {
                /* message уже декодировано */
            } else {
                (void)snprintf(message, sizeof(message), "tdlib_error");
                message_len = strlen(message);
            }
            char escaped[TG_ESCAPED_MAX];
            if (tg_json_escape(message, message_len, escaped, sizeof(escaped)) != TG_OK) {
                return TG_ERR_TOOBIG;
            }
            const int n = snprintf(out, out_size,
                                   "{\"id\":%llu,\"ok\":false,\"error\":{\"code\":%llu,"
                                   "\"message\":%s}}",
                                   (unsigned long long)id, (unsigned long long)code, escaped);
            if (n < 0 || (size_t)n >= out_size) {
                return TG_ERR_TOOBIG;
            }
            *out_len = (size_t)n;
            return TG_OK;
        }
        const int n = snprintf(out, out_size, "{\"id\":%llu,\"ok\":true,\"result\":",
                               (unsigned long long)id);
        if (n < 0 || (size_t)n >= out_size) {
            return TG_ERR_TOOBIG;
        }
        used = (size_t)n;
        if (!append_json(out, out_size, &used, json, len)) {
            return TG_ERR_TOOBIG;
        }
        out[used++] = '}';
        out[used] = '\0';
        *out_len = used;
        return TG_OK;
    }

    char escaped_type[TG_TYPE_MAX * 6u + 2u];
    if (tg_json_escape(type, type_len, escaped_type, sizeof(escaped_type)) != TG_OK) {
        return TG_ERR_TOOBIG;
    }
    const int n = snprintf(out, out_size, "{\"event\":%s,\"data\":", escaped_type);
    if (n < 0 || (size_t)n >= out_size) {
        return TG_ERR_TOOBIG;
    }
    used = (size_t)n;
    if (!append_json(out, out_size, &used, json, len)) {
        return TG_ERR_TOOBIG;
    }
    out[used++] = '}';
    out[used] = '\0';
    *out_len = used;
    return TG_OK;
}

bool tg_tdlib_router_request_id(const char *json, size_t len, uint64_t *id)
{
    if (json == NULL || id == NULL) {
        return false;
    }
    return member_u64(json, len, "id", id) && *id != 0;
}

bool tg_tdlib_router_response_id(const char *json, size_t len, uint64_t *id)
{
    if (json == NULL || id == NULL) {
        return false;
    }
    scan_member_t extra;
    memset(&extra, 0, sizeof(extra));
    if (scan_member(json, len, "@extra", &extra) != SCAN_OK || !extra.found || !extra.is_string) {
        return false;
    }
    char buffer[32];
    size_t buffer_len = 0;
    if (tg_json_decode_string(extra.value, buffer, sizeof(buffer), &buffer_len) != TG_OK) {
        return false;
    }
    return parse_u64_raw(tg_str_n(buffer, buffer_len), id) && *id != 0;
}

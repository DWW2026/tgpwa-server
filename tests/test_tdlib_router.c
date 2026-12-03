/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tgpwa/tdlib_router.h"

static int g_failures;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            g_failures++;                                                                          \
        }                                                                                          \
    } while (0)

#define CHECK_STR(actual, expected)                                                                \
    do {                                                                                           \
        if (strcmp((actual), (expected)) != 0) {                                                   \
            (void)fprintf(stderr, "FAIL %s:%d:\n  actual:   %s\n  expected: %s\n", __FILE__,       \
                          __LINE__, (actual), (expected));                                         \
            g_failures++;                                                                          \
        }                                                                                          \
    } while (0)

static bool check_request(tg_tdlib_router_t *router, const char *json, uint64_t now_ms,
                          tg_tdlib_decision_t *decision)
{
    return tg_tdlib_router_check(router, json, strlen(json), now_ms, decision);
}

static void test_basic_request(void)
{
    tg_tdlib_router_t *router = tg_tdlib_router_create(false);
    CHECK(router != NULL);
    if (router == NULL) {
        return;
    }

    const char *json =
        "{\"id\":42,\"method\":\"sendMessage\",\"params\":{\"chat_id\":123,\"text\":\"hi\"}}";
    tg_tdlib_decision_t decision;
    CHECK(check_request(router, json, 1000, &decision));
    CHECK(decision.allowed);
    CHECK(decision.id == 42);
    CHECK_STR(decision.method, "sendMessage");

    char out[1024];
    size_t out_len = 0;
    CHECK(tg_tdlib_router_prepare(&decision, json, strlen(json), out, sizeof(out), &out_len) ==
          TG_OK);
    CHECK_STR(out, "{\"@type\":\"sendMessage\",\"@extra\":\"42\",\"chat_id\":123,\"text\":\"hi\"}");
    CHECK(out_len == strlen(out));

    /* Папки чатов: список и содержимое конкретной папки разрешены. */
    const char *folders = "{\"id\":9,\"method\":\"getChatFolders\",\"params\":{}}";
    CHECK(check_request(router, folders, 1000, &decision));
    CHECK(decision.allowed);
    const char *folder = "{\"id\":10,\"method\":\"getChatFolder\",\"params\":{\"chat_folder_id\":1}}";
    CHECK(check_request(router, folder, 1000, &decision));
    CHECK(decision.allowed);

    /* Без params запрос всё равно валиден. */
    const char *no_params = "{\"id\":7,\"method\":\"getMe\"}";
    CHECK(check_request(router, no_params, 1000, &decision));
    CHECK(tg_tdlib_router_prepare(&decision, no_params, strlen(no_params), out, sizeof(out),
                                  &out_len) == TG_OK);
    CHECK_STR(out, "{\"@type\":\"getMe\",\"@extra\":\"7\"}");

    /* Пустой объект params не должен давать лишнюю запятую. */
    const char *empty = "{\"id\":8,\"method\":\"getMe\",\"params\":{}}";
    CHECK(check_request(router, empty, 1000, &decision));
    CHECK(tg_tdlib_router_prepare(&decision, empty, strlen(empty), out, sizeof(out), &out_len) ==
          TG_OK);
    CHECK_STR(out, "{\"@type\":\"getMe\",\"@extra\":\"8\"}");

    tg_tdlib_router_destroy(router);
}

static void test_rejections(void)
{
    tg_tdlib_router_t *router = tg_tdlib_router_create(false);
    CHECK(router != NULL);
    if (router == NULL) {
        return;
    }
    tg_tdlib_decision_t decision;

    struct {
        const char *json;
        int code;
        const char *error;
    } cases[] = {
        { "{\"method\":\"getMe\"}", 400, "bad_request" },
        { "{\"id\":0,\"method\":\"getMe\"}", 400, "bad_request" },
        { "{\"id\":\"1\",\"method\":\"getMe\"}", 400, "bad_request" },
        { "{\"id\":1}", 400, "bad_request" },
        { "{\"id\":1,\"method\":5}", 400, "bad_request" },
        { "{\"id\":1,\"method\":\"getMe\",\"params\":[1,2]}", 400, "bad_request" },
        { "{\"id\":1,\"method\":\"getMe\",\"@extra\":\"5\"}", 400, "bad_request" },
        { "{\"id\":1,", 400, "bad_request" },
        { "not json", 400, "bad_request" },
        { "{\"id\":1,\"method\":\"getSupergroupMembers\"}", 403, "method_not_allowed" },
        { "{\"id\":1,\"method\":\"\"}", 400, "bad_request" },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        const bool allowed = check_request(router, cases[i].json, 1000, &decision);
        if (allowed || decision.error_code != cases[i].code ||
            decision.error == NULL || strcmp(decision.error, cases[i].error) != 0) {
            (void)fprintf(stderr, "FAIL reject case %zu: %s (allowed=%d code=%d error=%s)\n", i,
                          cases[i].json, (int)allowed, decision.error_code,
                          decision.error != NULL ? decision.error : "(null)");
            g_failures++;
        }
    }

    /* prepare не должен принимать запрос с подменой @extra в params. */
    const char *sneaky = "{\"id\":1,\"method\":\"getMe\",\"params\":{\"@extra\":\"9\"}}";
    CHECK(check_request(router, sneaky, 1000, &decision));
    char out[512];
    size_t out_len = 0;
    CHECK(tg_tdlib_router_prepare(&decision, sneaky, strlen(sneaky), out, sizeof(out), &out_len) ==
          TG_ERR_FORMAT);

    const char *sneaky_type = "{\"id\":1,\"method\":\"getMe\",\"params\":{\"@type\":\"error\"}}";
    CHECK(check_request(router, sneaky_type, 1000, &decision));
    CHECK(tg_tdlib_router_prepare(&decision, sneaky_type, strlen(sneaky_type), out, sizeof(out),
                                  &out_len) == TG_ERR_FORMAT);

    /* prepare отвергает запрос без decision.allowed. */
    memset(&decision, 0, sizeof(decision));
    decision.id = 1;
    CHECK(tg_tdlib_router_prepare(&decision, "{\"id\":1,\"method\":\"getMe\"}", 26, out,
                                  sizeof(out), &out_len) == TG_ERR_INVAL);

    tg_tdlib_router_destroy(router);
}

static void test_wrap(void)
{
    char out[1024];
    size_t out_len = 0;

    const char *result = "{\"@type\":\"message\",\"@extra\":\"42\",\"id\":999}";
    CHECK(tg_tdlib_router_wrap(result, strlen(result), out, sizeof(out), &out_len) == TG_OK);
    CHECK_STR(out,
              "{\"id\":42,\"ok\":true,\"result\":{\"@type\":\"message\",\"@extra\":\"42\","
              "\"id\":999}}");

    const char *error =
        "{\"@type\":\"error\",\"@extra\":\"7\",\"code\":429,\"message\":\"Too Many Requests\"}";
    CHECK(tg_tdlib_router_wrap(error, strlen(error), out, sizeof(out), &out_len) == TG_OK);
    CHECK_STR(out,
              "{\"id\":7,\"ok\":false,\"error\":{\"code\":429,\"message\":\"Too Many Requests\"}}");

    const char *event = "{\"@type\":\"updateNewMessage\",\"message\":{}}";
    CHECK(tg_tdlib_router_wrap(event, strlen(event), out, sizeof(out), &out_len) == TG_OK);
    CHECK_STR(out,
              "{\"event\":\"updateNewMessage\",\"data\":{\"@type\":\"updateNewMessage\","
              "\"message\":{}}}");

    /* @type экранируется при переносе в event. */
    const char *escaped_type = "{\"@type\":\"a\\\"b\"}";
    CHECK(tg_tdlib_router_wrap(escaped_type, strlen(escaped_type), out, sizeof(out), &out_len) ==
          TG_OK);
    CHECK_STR(out, "{\"event\":\"a\\\"b\",\"data\":{\"@type\":\"a\\\"b\"}}");

    /* Ответ без @type — ошибка. */
    const char *no_type = "{\"ok\":true}";
    CHECK(tg_tdlib_router_wrap(no_type, strlen(no_type), out, sizeof(out), &out_len) ==
          TG_ERR_FORMAT);

    /* Нечисловой @extra отвергается. */
    const char *bad_extra = "{\"@type\":\"ok\",\"@extra\":\"abc\"}";
    CHECK(tg_tdlib_router_wrap(bad_extra, strlen(bad_extra), out, sizeof(out), &out_len) ==
          TG_ERR_FORMAT);

    /* Маленький выходной буфер — TOOBIG, без переполнения. */
    CHECK(tg_tdlib_router_wrap(result, strlen(result), out, 8, &out_len) == TG_ERR_TOOBIG);

    /* Извлечение id ответа для корреляции. */
    uint64_t response_id = 0;
    CHECK(tg_tdlib_router_response_id(result, strlen(result), &response_id));
    CHECK(response_id == 42);
    CHECK(!tg_tdlib_router_response_id(event, strlen(event), &response_id));
    const char *non_numeric_extra = "{\"@type\":\"ok\",\"@extra\":\"x\"}";
    CHECK(!tg_tdlib_router_response_id(non_numeric_extra, strlen(non_numeric_extra),
                                       &response_id));
    const char *zero_extra = "{\"@type\":\"ok\",\"@extra\":\"0\"}";
    CHECK(!tg_tdlib_router_response_id(zero_extra, strlen(zero_extra), &response_id));

    uint64_t request_id = 0;
    const char *request = "{\"id\":42,\"method\":\"getMe\"}";
    CHECK(tg_tdlib_router_request_id(request, strlen(request), &request_id));
    CHECK(request_id == 42);
    const char *no_id = "{\"method\":\"getMe\"}";
    CHECK(!tg_tdlib_router_request_id(no_id, strlen(no_id), &request_id));
    const char *zero_id = "{\"id\":0,\"method\":\"getMe\"}";
    CHECK(!tg_tdlib_router_request_id(zero_id, strlen(zero_id), &request_id));

    tg_tdlib_router_destroy(NULL);
}

static void test_limits(void)
{
    tg_tdlib_router_t *router = tg_tdlib_router_create(false);
    CHECK(router != NULL);
    if (router == NULL) {
        return;
    }
    const char *send = "{\"id\":1,\"method\":\"sendMessage\",\"params\":{\"chat_id\":1}}";
    tg_tdlib_decision_t decision;
    for (int i = 0; i < 30; i++) {
        CHECK(check_request(router, send, 1000, &decision));
    }
    CHECK(!check_request(router, send, 1000, &decision));
    CHECK(decision.error_code == 429);
    CHECK(decision.error != NULL && strcmp(decision.error, "rate_limited") == 0);
    CHECK(decision.retry_after_ms > 0);
    /* Через минуту ведро полностью восстановилось. */
    CHECK(check_request(router, send, 61000, &decision));

    const char *login = "{\"id\":2,\"method\":\"setAuthenticationPhoneNumber\",\"params\":{}}";
    CHECK(check_request(router, login, 200000, &decision));
    CHECK(check_request(router, login, 200000, &decision));
    CHECK(!check_request(router, login, 200000, &decision));
    CHECK(decision.error_code == 429);
    CHECK(decision.retry_after_ms > 0 && decision.retry_after_ms <= 300000u);

    /* 5 в сутки: два уже израсходованы. */
    CHECK(check_request(router, login, 500000, &decision));
    CHECK(check_request(router, login, 500000, &decision));
    CHECK(check_request(router, login, 800000, &decision));
    CHECK(!check_request(router, login, 800000, &decision));
    CHECK(decision.error_code == 429);
    CHECK(decision.retry_after_ms > 0 && decision.retry_after_ms <= 24u * 60u * 60u * 1000u);

    const char *search = "{\"id\":3,\"method\":\"getChatHistory\",\"params\":{}}";
    CHECK(check_request(router, search, 1000000, &decision));
    CHECK(!check_request(router, search, 1000000, &decision));
    CHECK(decision.retry_after_ms > 0 && decision.retry_after_ms <= 5000u);
    CHECK(check_request(router, search, 1005000, &decision));

    tg_tdlib_router_destroy(router);

    /* Собственный api_id: технические лимиты не применяются. */
    router = tg_tdlib_router_create(true);
    CHECK(router != NULL);
    if (router == NULL) {
        return;
    }
    for (int i = 0; i < 200; i++) {
        if (!check_request(router, send, 2000000, &decision)) {
            (void)fprintf(stderr, "FAIL own api_id limit at %d\n", i);
            g_failures++;
            break;
        }
    }
    tg_tdlib_router_destroy(router);
}

static void test_large_response(void)
{
    /* Ответ TDLib легко превышает 256 JSON-узлов: роутер обязан его обернуть. */
    char big[8192];
    size_t used = 0;
    used += (size_t)snprintf(big, sizeof(big), "{\"@type\":\"chats\",\"@extra\":\"5\",\"chat_ids\":[");
    for (int i = 0; i < 500; i++) {
        used += (size_t)snprintf(big + used, sizeof(big) - used, "%s%d", (i == 0) ? "" : ",", i);
    }
    used += (size_t)snprintf(big + used, sizeof(big) - used, "]}");

    char out[16384];
    size_t out_len = 0;
    CHECK(tg_tdlib_router_wrap(big, used, out, sizeof(out), &out_len) == TG_OK);
    CHECK(strncmp(out, "{\"id\":5,\"ok\":true,\"result\":{\"@type\":\"chats\"", 43) == 0);
    CHECK(out[out_len - 1u] == '}');
}

int main(void)
{
    test_basic_request();
    test_rejections();
    test_wrap();
    test_limits();
    test_large_response();
    if (g_failures != 0) {
        (void)fprintf(stderr, "%d check(s) failed\n", g_failures);
        return EXIT_FAILURE;
    }
    (void)printf("tdlib_router: ok\n");
    return EXIT_SUCCESS;
}

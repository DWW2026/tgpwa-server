/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "tgpwa/auth.h"
#include "tgpwa/util.h"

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

static bool fingerprint_valid(const char *fp)
{
    if (strlen(fp) != 64u) {
        return false;
    }
    for (size_t i = 0; i < 64u; i++) {
        const char c = fp[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return true;
}

static void test_defaults(void)
{
    tg_auth_device_t device;
    tg_auth_device_defaults(&device);
    CHECK_STR(device.device_model, "TGPWA Web");
    CHECK_STR(device.application_version, TG_VERSION_STRING);
    CHECK(device.use_message_database);
    CHECK(!device.use_secret_chats);
    CHECK(fingerprint_valid(device.fingerprint));
}

static void test_user_agents(void)
{
    struct {
        const char *ua;
        const char *model;
        const char *version;
    } cases[] = {
        { "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36", "Pixel 7", "Android 13" },
        { "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) Mobile/15E148", "iPhone",
          "iOS 17.1" },
        { "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Gecko/20100101", "Windows",
          "Windows NT 10.0" },
        { "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5) Safari/605.1", "Macintosh", "macOS 13.5" },
        { "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0", "Linux", "Linux" },
    };
    for (size_t i = 0; i < TG_ARRAY_LEN(cases); i++) {
        tg_auth_device_t device;
        tg_auth_device_defaults(&device);
        CHECK(tg_auth_device_from_ua(cases[i].ua, &device) == TG_OK);
        if (strcmp(device.device_model, cases[i].model) != 0 ||
            strcmp(device.system_version, cases[i].version) != 0) {
            (void)fprintf(stderr, "FAIL UA %zu: %s / %s (expected %s / %s)\n", i,
                          device.device_model, device.system_version, cases[i].model,
                          cases[i].version);
            g_failures++;
        }
        CHECK(fingerprint_valid(device.fingerprint));
    }

    tg_auth_device_t device;
    tg_auth_device_defaults(&device);
    CHECK(tg_auth_device_from_ua("curl/8.0", &device) == TG_ERR_NOTFOUND);
    CHECK(tg_auth_device_from_ua(NULL, &device) == TG_OK);
    CHECK(tg_auth_device_from_ua("Mozilla/5.0", &device) == TG_ERR_NOTFOUND);
}

static void test_fingerprint_changes(void)
{
    tg_auth_device_t a;
    tg_auth_device_defaults(&a);
    tg_auth_device_t b = a;
    (void)tg_strlcpy(b.device_model, "Other", sizeof(b.device_model));
    CHECK(tg_auth_device_fingerprint(&b) == TG_OK);
    CHECK(strcmp(a.fingerprint, b.fingerprint) != 0);
}

static void test_session_file(const char *dir)
{
    char path[512];
    (void)snprintf(path, sizeof(path), "%s/session.json", dir);

    tg_auth_device_t device;
    tg_auth_device_defaults(&device);
    CHECK(tg_auth_device_save(path, &device) == TG_OK);

    struct stat st;
    CHECK(stat(path, &st) == 0);
    CHECK((st.st_mode & 077) == 0);

    tg_auth_device_t loaded;
    CHECK(tg_auth_device_load(path, &loaded) == TG_OK);
    CHECK_STR(loaded.device_model, device.device_model);
    CHECK_STR(loaded.fingerprint, device.fingerprint);

    /* Подмена отпечатка отвергается. */
    char buf[4096];
    FILE *f = fopen(path, "rb");
    CHECK(f != NULL);
    if (f != NULL) {
        const size_t n = fread(buf, 1, sizeof(buf) - 1u, f);
        (void)fclose(f);
        buf[n] = '\0';
        char *fp = strstr(buf, "\"fingerprint\":\"");
        CHECK(fp != NULL);
        if (fp != NULL) {
            fp += strlen("\"fingerprint\":\"");
            fp[0] = (fp[0] == 'a') ? 'b' : 'a';
            f = fopen(path, "wb");
            CHECK(f != NULL);
            if (f != NULL) {
                (void)fwrite(buf, 1, n, f);
                (void)fclose(f);
            }
            (void)chmod(path, 0600);
            CHECK(tg_auth_device_load(path, &loaded) == TG_ERR_SIG);
        }
    }

    /* Слишком широкие права — отказ. */
    CHECK(tg_auth_device_save(path, &device) == TG_OK);
    (void)chmod(path, 0644);
    CHECK(tg_auth_device_load(path, &loaded) == TG_ERR_AUTH);
    (void)chmod(path, 0600);

    /* Неверная магия. */
    f = fopen(path, "rb");
    CHECK(f != NULL);
    if (f != NULL) {
        const size_t n = fread(buf, 1, sizeof(buf) - 1u, f);
        (void)fclose(f);
        buf[n] = '\0';
        char *magic = strstr(buf, "TGSE1");
        CHECK(magic != NULL);
        if (magic != NULL) {
            memcpy(magic, "TGSE2", 5);
            f = fopen(path, "wb");
            CHECK(f != NULL);
            if (f != NULL) {
                (void)fwrite(buf, 1, n, f);
                (void)fclose(f);
            }
            (void)chmod(path, 0600);
            CHECK(tg_auth_device_load(path, &loaded) == TG_ERR_FORMAT);
        }
    }

    CHECK(tg_auth_device_load("/nonexistent/session.json", &loaded) == TG_ERR_IO);
}

static void test_parameters(void)
{
    tg_auth_t *auth = tg_auth_create(NULL, false);
    CHECK(auth != NULL);
    if (auth == NULL) {
        return;
    }
    tg_auth_set_api(auth, 12345, "0123456789abcdef0123456789abcdef");
    char out[2048];
    size_t out_len = 0;
    CHECK(tg_auth_build_parameters(auth, out, sizeof(out), &out_len) == TG_OK);
    CHECK(strstr(out, "\"@type\":\"setTdlibParameters\"") != NULL);
    CHECK(strstr(out, "\"api_id\":12345") != NULL);
    CHECK(strstr(out, "\"api_hash\":\"0123456789abcdef0123456789abcdef\"") != NULL);
    CHECK(strstr(out, "\"use_message_database\":true") != NULL);
    CHECK(strstr(out, "\"use_secret_chats\":false") != NULL);
    CHECK(strstr(out, "\"device_model\":\"TGPWA Web\"") != NULL);

    CHECK(tg_auth_build_parameters(auth, out, 8, &out_len) == TG_ERR_TOOBIG);
    CHECK(tg_auth_build_parameters(NULL, out, sizeof(out), &out_len) == TG_ERR_INVAL);

    tg_auth_destroy(auth);
}

static void test_apply_update(void)
{
    tg_auth_t *auth = tg_auth_create(NULL, false);
    CHECK(auth != NULL);
    if (auth == NULL) {
        return;
    }
    tg_auth_set_api(auth, 777, "abcdef");

    const char *wait_params = "{\"@type\":\"updateAuthorizationState\",\"authorization_state\":"
                              "{\"@type\":\"authorizationStateWaitTdlibParameters\"}}";
    char params[2048];
    size_t params_len = 0;
    CHECK(tg_auth_apply_update(auth, wait_params, strlen(wait_params), params, sizeof(params),
                               &params_len) == TG_AUTH_UPDATE_PARAMETERS);
    CHECK(params_len > 0);
    CHECK(strstr(params, "\"api_id\":777") != NULL);
    CHECK(tg_auth_state(auth) == TG_AUTH_STATE_WAIT_PARAMS);

    const char *wait_code = "{\"@type\":\"updateAuthorizationState\",\"authorization_state\":"
                            "{\"@type\":\"authorizationStateWaitCode\"}}";
    CHECK(tg_auth_apply_update(auth, wait_code, strlen(wait_code), params, sizeof(params),
                               &params_len) == TG_AUTH_UPDATE_STATE);
    CHECK(tg_auth_state(auth) == TG_AUTH_STATE_WAIT_CODE);

    const char *not_auth = "{\"@type\":\"updateNewMessage\"}";
    CHECK(tg_auth_apply_update(auth, not_auth, strlen(not_auth), params, sizeof(params),
                               &params_len) == TG_AUTH_UPDATE_NONE);
    CHECK(tg_auth_state(auth) == TG_AUTH_STATE_WAIT_CODE);

    CHECK(tg_auth_apply_update(auth, "not json", 8, params, sizeof(params), &params_len) ==
          TG_AUTH_UPDATE_NONE);

    tg_auth_destroy(auth);

    /* Без api_id параметры не отправляются. */
    auth = tg_auth_create(NULL, false);
    CHECK(auth != NULL);
    if (auth != NULL) {
        CHECK(tg_auth_apply_update(auth, wait_params, strlen(wait_params), params, sizeof(params),
                                   &params_len) == TG_AUTH_UPDATE_STATE);
        CHECK(tg_auth_state(auth) == TG_AUTH_STATE_WAIT_PARAMS);
        tg_auth_destroy(auth);
    }
}

static void test_methods(void)
{
    tg_auth_t *auth = tg_auth_create(NULL, false);
    CHECK(auth != NULL);
    if (auth == NULL) {
        return;
    }
    CHECK(tg_auth_method_allowed(auth, "getAuthorizationState"));
    CHECK(!tg_auth_method_allowed(auth, "getChats"));

    const char *wait_phone = "{\"@type\":\"updateAuthorizationState\",\"authorization_state\":"
                             "{\"@type\":\"authorizationStateWaitPhoneNumber\"}}";
    char params[256];
    size_t params_len = 0;
    (void)tg_auth_apply_update(auth, wait_phone, strlen(wait_phone), params, sizeof(params),
                               &params_len);
    CHECK(tg_auth_method_allowed(auth, "setAuthenticationPhoneNumber"));
    CHECK(!tg_auth_method_allowed(auth, "checkAuthenticationCode"));
    CHECK(!tg_auth_method_allowed(auth, "getChats"));

    const char *ready = "{\"@type\":\"updateAuthorizationState\",\"authorization_state\":"
                        "{\"@type\":\"authorizationStateReady\"}}";
    (void)tg_auth_apply_update(auth, ready, strlen(ready), params, sizeof(params), &params_len);
    CHECK(tg_auth_method_allowed(auth, "getChats"));
    CHECK(tg_auth_method_allowed(auth, "sendMessage"));

    tg_auth_destroy(auth);
    CHECK(tg_auth_method_allowed(NULL, "anything"));
}

static void test_observe_user_agent(const char *dir)
{
    char path[512];
    (void)snprintf(path, sizeof(path), "%s/session-ua.json", dir);

    tg_auth_t *auth = tg_auth_create(NULL, false);
    CHECK(auth != NULL);
    if (auth == NULL) {
        return;
    }
    tg_auth_set_session_path(auth, path);
    CHECK(tg_auth_observe_user_agent(
              auth, "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36") == TG_OK);
    CHECK(tg_auth_device(auth) != NULL);
    if (tg_auth_device(auth) != NULL) {
        CHECK_STR(tg_auth_device(auth)->device_model, "Pixel 7");
    }
    struct stat st;
    CHECK(stat(path, &st) == 0);
    CHECK((st.st_mode & 077) == 0);

    /* Повторный UA устройство не меняет. */
    CHECK(tg_auth_observe_user_agent(
              auth, "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X)") == TG_OK);
    CHECK_STR(tg_auth_device(auth)->device_model, "Pixel 7");

    /* Неизвестный UA не фиксируется. */
    tg_auth_t *other = tg_auth_create(NULL, false);
    CHECK(other != NULL);
    if (other != NULL) {
        CHECK(tg_auth_observe_user_agent(other, "curl/8.0") == TG_ERR_NOTFOUND);
        tg_auth_destroy(other);
    }

    /* Заблокированное устройство игнорирует UA. */
    tg_auth_device_t locked_device;
    tg_auth_device_defaults(&locked_device);
    tg_auth_t *locked = tg_auth_create(&locked_device, true);
    CHECK(locked != NULL);
    if (locked != NULL) {
        CHECK(tg_auth_observe_user_agent(
                  locked, "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36") == TG_OK);
        CHECK_STR(tg_auth_device(locked)->device_model, "TGPWA Web");
        tg_auth_destroy(locked);
    }

    tg_auth_destroy(auth);
    (void)unlink(path);
}

int main(void)
{
    char dir[] = "/tmp/tgpwa-auth-test-XXXXXX";
    if (mkdtemp(dir) == NULL) {
        (void)fprintf(stderr, "test_auth: mkdtemp failed\n");
        return 1;
    }

    test_defaults();
    test_user_agents();
    test_fingerprint_changes();
    test_session_file(dir);
    test_parameters();
    test_apply_update();
    test_methods();
    test_observe_user_agent(dir);

    char path[512];
    (void)snprintf(path, sizeof(path), "%s/session.json", dir);
    (void)unlink(path);
    (void)rmdir(dir);

    if (g_failures != 0) {
        (void)fprintf(stderr, "%d check(s) failed\n", g_failures);
        return EXIT_FAILURE;
    }
    (void)printf("auth: ok\n");
    return EXIT_SUCCESS;
}

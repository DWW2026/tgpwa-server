/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tgpwa/tdlib_dl.h"

/* Символы фейковой libtdjson (fake_tdjson.c). */
const char *fake_last_request(void);
void fake_set_response(const char *json);
void fake_set_execute_result(const char *json);
void fake_reset(void);
int fake_destroy_count(void);

static int g_failures;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            g_failures++;                                                                          \
        }                                                                                          \
    } while (0)

int main(void)
{
    const char *path = getenv("TGPWA_FAKE_TDJSON");
    if (path == NULL || path[0] == '\0') {
        (void)fprintf(stderr, "SKIP: TGPWA_FAKE_TDJSON не задан\n");
        return 77;
    }

    tg_tdlib_dl_t *dl = tg_tdlib_dl_open(path);
    CHECK(dl != NULL);
    if (dl == NULL) {
        return 1;
    }
    CHECK(tg_tdlib_dl_path(dl) != NULL);
    CHECK(tg_tdlib_dl_path(dl) != NULL && strcmp(tg_tdlib_dl_path(dl), path) == 0);
    CHECK(tg_tdlib_dl_error(dl)[0] == '\0');

    tg_tdlib_backend_t backend;
    memset(&backend, 0, sizeof(backend));
    CHECK(tg_tdlib_dl_backend(dl, &backend) == TG_OK);
    CHECK(backend.send != NULL && backend.receive != NULL && backend.user == dl);

    fake_reset();
    backend.send(backend.user, "{\"@type\":\"test\"}");
    CHECK(strcmp(fake_last_request(), "{\"@type\":\"test\"}") == 0);
    CHECK(backend.receive(backend.user, 0.0) == NULL);
    fake_set_response("{\"ok\":true}");
    const char *resp = backend.receive(backend.user, 0.0);
    CHECK(resp != NULL && strcmp(resp, "{\"ok\":true}") == 0);
    CHECK(backend.receive(backend.user, 0.0) == NULL);

    CHECK(tg_tdlib_dl_has_execute(dl));
    fake_set_execute_result("{\"x\":1}");
    const char *ex = tg_tdlib_dl_execute(dl, "{\"@type\":\"sync\"}");
    CHECK(ex != NULL && strcmp(ex, "{\"x\":1}") == 0);

    tg_tdlib_dl_close(dl);
    CHECK(fake_destroy_count() == 1);

    /* Несуществующий путь: объект создаётся, но путь пуст и есть ошибка. */
    dl = tg_tdlib_dl_open("/nonexistent/tgpwa/libtdjson.so");
    CHECK(dl != NULL);
    if (dl != NULL) {
        CHECK(tg_tdlib_dl_path(dl) == NULL);
        CHECK(tg_tdlib_dl_error(dl)[0] != '\0');
        tg_tdlib_backend_t bad;
        memset(&bad, 0, sizeof(bad));
        CHECK(tg_tdlib_dl_backend(dl, &bad) == TG_ERR_STATE);
        CHECK(!tg_tdlib_dl_has_execute(dl));
        CHECK(tg_tdlib_dl_execute(dl, "{}") == NULL);
        tg_tdlib_dl_close(dl);
    }

    /* explicit_path == NULL: используется TGPWA_TDJSON_PATH. */
    CHECK(setenv("TGPWA_TDJSON_PATH", path, 1) == 0);
    dl = tg_tdlib_dl_open(NULL);
    CHECK(dl != NULL && tg_tdlib_dl_path(dl) != NULL);
    tg_tdlib_dl_close(dl);
    (void)unsetenv("TGPWA_TDJSON_PATH");

    if (g_failures != 0) {
        (void)fprintf(stderr, "test_tdlib_dl: %d failure(s)\n", g_failures);
        return 1;
    }
    (void)printf("test_tdlib_dl: ok\n");
    return 0;
}

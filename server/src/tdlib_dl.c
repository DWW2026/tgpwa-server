/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/tdlib_dl.h"

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tgpwa/log.h"

/* Функции libtdjson (C-API TDLib). Загружаются через dlsym, чтобы сервер
 * собирался без TDLib и мог использовать предсобранную библиотеку из релиза
 * либо системную. */

typedef void *(*td_create_fn)(void);
typedef void (*td_send_fn)(void *client, const char *request);
typedef const char *(*td_receive_fn)(void *client, double timeout);
typedef void (*td_destroy_fn)(void *client);
typedef const char *(*td_execute_fn)(void *client, const char *request);
typedef void (*td_log_cb_fn)(int verbosity_level, const char *message);
typedef void (*td_set_log_cb_fn)(int max_verbosity_level, td_log_cb_fn callback);

struct tg_tdlib_dl {
    void *handle;
    void *client;
    td_create_fn create;
    td_send_fn send;
    td_receive_fn receive;
    td_destroy_fn destroy;
    td_execute_fn execute;
    char path[TG_MAX_PATH_BYTES];
    char error[256];
};

/* Порядок важен: сначала явный путь, затем переменная окружения, затем
 * стандартные имена (поиск по ldconfig-путям), затем типовые каталоги. */
static const char *const k_lib_dirs[] = {
    "/usr/local/lib",
    "/usr/lib",
    "/usr/lib64",
    "/usr/lib/x86_64-linux-gnu",
    "/usr/lib/aarch64-linux-gnu",
    "/opt/tgpwa/lib",
};

static const char *const k_lib_names[] = {
    "libtdjson.so.1",
    "libtdjson.so",
    "libtdjson.dylib",
    "tdjson.dll",
};

static void set_error(tg_tdlib_dl_t *dl, const char *fmt, const char *arg)
{
    if (dl == NULL) {
        return;
    }
    (void)snprintf(dl->error, sizeof(dl->error), fmt, arg != NULL ? arg : "");
}

/* Копирует символ dlsym в переменную-указатель без приведения void* к
 * function pointer (ISO C запрещает прямое преобразование, -Wpedantic). */
static bool load_symbol(tg_tdlib_dl_t *dl, const char *name, void *out, size_t out_size)
{
    if (dl->handle == NULL || out == NULL || out_size != sizeof(void *)) {
        return false;
    }
    (void)dlerror();
    void *sym = dlsym(dl->handle, name);
    if (dlerror() != NULL || sym == NULL) {
        return false;
    }
    memcpy(out, &sym, sizeof(sym));
    return true;
}

static tg_log_level_t map_verbosity(int verbosity)
{
    if (verbosity <= 1) {
        return TG_LOG_LEVEL_ERROR;
    }
    if (verbosity == 2) {
        return TG_LOG_LEVEL_WARN;
    }
    if (verbosity == 3) {
        return TG_LOG_LEVEL_INFO;
    }
    if (verbosity == 4) {
        return TG_LOG_LEVEL_DEBUG;
    }
    return TG_LOG_LEVEL_TRACE;
}

/* TDLib зовёт колбэк из собственных потоков; tg_log_emit потокобезопасен. */
static void tdlib_log_callback(int verbosity, const char *message)
{
    if (message == NULL) {
        return;
    }
    char buf[1024];
    size_t len = strnlen(message, sizeof(buf) - 1u);
    while (len > 0 && (message[len - 1] == '\n' || message[len - 1] == '\r')) {
        len--;
    }
    memcpy(buf, message, len);
    buf[len] = '\0';
    tg_log_emit(map_verbosity(verbosity), __FILE__, __LINE__, "tdlib", "%s", buf);
}

static void setup_logging(tg_tdlib_dl_t *dl)
{
    td_set_log_cb_fn set_cb = NULL;
    if (!load_symbol(dl, "td_set_log_message_callback", &set_cb, sizeof(set_cb)) ||
        set_cb == NULL) {
        return;
    }
    int verbosity = 1;
    const char *env = getenv("TGPWA_TDLOG_VERBOSITY");
    if (env != NULL && env[0] != '\0') {
        char *end = NULL;
        const long value = strtol(env, &end, 10);
        if (end != env && *end == '\0' && value >= 0 && value <= 5) {
            verbosity = (int)value;
        }
    }
    set_cb(verbosity, tdlib_log_callback);
}

static bool resolve_required(tg_tdlib_dl_t *dl)
{
    if (!load_symbol(dl, "td_json_client_create", &dl->create, sizeof(dl->create)) ||
        !load_symbol(dl, "td_json_client_send", &dl->send, sizeof(dl->send)) ||
        !load_symbol(dl, "td_json_client_receive", &dl->receive, sizeof(dl->receive)) ||
        !load_symbol(dl, "td_json_client_destroy", &dl->destroy, sizeof(dl->destroy))) {
        return false;
    }
    /* execute опционален: нужен только для синхронных запросов. */
    (void)load_symbol(dl, "td_json_client_execute", &dl->execute, sizeof(dl->execute));
    return true;
}

static bool try_open(tg_tdlib_dl_t *dl, const char *candidate)
{
    if (candidate == NULL || candidate[0] == '\0') {
        return false;
    }
    (void)dlerror();
    void *handle = dlopen(candidate, RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) {
        const char *err = dlerror();
        set_error(dl, "dlopen %s", err != NULL ? err : candidate);
        TG_LOG_DEBUG("tdlib: %s не загружена: %s", candidate, dl->error);
        return false;
    }

    dl->handle = handle;
    if (!resolve_required(dl)) {
        set_error(dl, "в %s нет обязательных символов td_json_client_*", candidate);
        TG_LOG_DEBUG("tdlib: %s", dl->error);
        (void)dlclose(handle);
        dl->handle = NULL;
        dl->create = NULL;
        dl->send = NULL;
        dl->receive = NULL;
        dl->destroy = NULL;
        dl->execute = NULL;
        return false;
    }

    (void)snprintf(dl->path, sizeof(dl->path), "%s", candidate);
    dl->error[0] = '\0';
    return true;
}

static bool try_candidate(tg_tdlib_dl_t *dl, const char *dir, const char *name)
{
    char buf[TG_MAX_PATH_BYTES];
    if (dir == NULL) {
        (void)snprintf(buf, sizeof(buf), "%s", name);
    } else {
        (void)snprintf(buf, sizeof(buf), "%s/%s", dir, name);
    }
    return try_open(dl, buf);
}

tg_tdlib_dl_t *tg_tdlib_dl_open(const char *explicit_path)
{
    tg_tdlib_dl_t *dl = calloc(1, sizeof(*dl));
    if (dl == NULL) {
        return NULL;
    }
    dl->path[0] = '\0';
    set_error(dl, "libtdjson не найдена", NULL);

    if (explicit_path != NULL && explicit_path[0] != '\0') {
        if (try_open(dl, explicit_path)) {
            setup_logging(dl);
            TG_LOG_INFO("tdlib: загружена %s", dl->path);
            return dl;
        }
        /* Явный путь задан, но не загрузился — не подменяем молча системной. */
        TG_LOG_ERROR("tdlib: явный путь %s не загружен (%s)", explicit_path, dl->error);
        return dl;
    }

    const char *env = getenv("TGPWA_TDJSON_PATH");
    if (env != NULL && env[0] != '\0' && try_open(dl, env)) {
        setup_logging(dl);
        TG_LOG_INFO("tdlib: загружена %s (TGPWA_TDJSON_PATH)", dl->path);
        return dl;
    }

    for (size_t i = 0; i < TG_ARRAY_LEN(k_lib_names); i++) {
        if (try_candidate(dl, NULL, k_lib_names[i])) {
            setup_logging(dl);
            TG_LOG_INFO("tdlib: загружена %s", dl->path);
            return dl;
        }
    }
    for (size_t d = 0; d < TG_ARRAY_LEN(k_lib_dirs); d++) {
        for (size_t i = 0; i < TG_ARRAY_LEN(k_lib_names); i++) {
            if (try_candidate(dl, k_lib_dirs[d], k_lib_names[i])) {
                setup_logging(dl);
                TG_LOG_INFO("tdlib: загружена %s", dl->path);
                return dl;
            }
        }
    }

    TG_LOG_WARN("tdlib: libtdjson не найдена (%s)", dl->error);
    return dl;
}

void tg_tdlib_dl_close(tg_tdlib_dl_t *dl)
{
    if (dl == NULL) {
        return;
    }
    if (dl->client != NULL && dl->destroy != NULL) {
        dl->destroy(dl->client);
        dl->client = NULL;
    }
    if (dl->handle != NULL) {
        (void)dlclose(dl->handle);
        dl->handle = NULL;
    }
    free(dl);
}

const char *tg_tdlib_dl_error(const tg_tdlib_dl_t *dl)
{
    return (dl != NULL) ? dl->error : "tdlib: нет объекта загрузчика";
}

const char *tg_tdlib_dl_path(const tg_tdlib_dl_t *dl)
{
    if (dl == NULL || dl->path[0] == '\0') {
        return NULL;
    }
    return dl->path;
}

static void backend_send(void *user, const char *json)
{
    tg_tdlib_dl_t *dl = user;
    if (dl != NULL && dl->client != NULL && dl->send != NULL && json != NULL) {
        dl->send(dl->client, json);
    }
}

static const char *backend_receive(void *user, double timeout_sec)
{
    tg_tdlib_dl_t *dl = user;
    if (dl == NULL || dl->client == NULL || dl->receive == NULL) {
        return NULL;
    }
    return dl->receive(dl->client, timeout_sec);
}

tg_status_t tg_tdlib_dl_backend(tg_tdlib_dl_t *dl, tg_tdlib_backend_t *out)
{
    if (dl == NULL || out == NULL) {
        return TG_ERR_INVAL;
    }
    if (dl->handle == NULL || dl->create == NULL) {
        return TG_ERR_STATE;
    }
    if (dl->client == NULL) {
        dl->client = dl->create();
        if (dl->client == NULL) {
            set_error(dl, "td_json_client_create вернул NULL", NULL);
            TG_LOG_ERROR("tdlib: %s", dl->error);
            return TG_ERR_STATE;
        }
    }
    memset(out, 0, sizeof(*out));
    out->user = dl;
    out->send = backend_send;
    out->receive = backend_receive;
    return TG_OK;
}

bool tg_tdlib_dl_has_execute(const tg_tdlib_dl_t *dl)
{
    return dl != NULL && dl->client != NULL && dl->execute != NULL;
}

const char *tg_tdlib_dl_execute(tg_tdlib_dl_t *dl, const char *request)
{
    if (dl == NULL || dl->client == NULL || dl->execute == NULL || request == NULL) {
        return NULL;
    }
    return dl->execute(dl->client, request);
}

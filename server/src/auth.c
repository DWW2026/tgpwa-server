/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/auth.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "tgpwa/json.h"
#include "tgpwa/log.h"
#include "tgpwa/secure.h"
#include "tgpwa/util.h"

#define TG_AUTH_SESSION_MAGIC "TGSE1"
#define TG_AUTH_SESSION_MAX 4096u
#define TG_AUTH_ESCAPED_MAX 1024u

struct tg_auth {
    tg_auth_device_t device;
    bool device_locked;
    bool ua_applied;
    char session_path[TG_AUTH_PATH_MAX];
    bool has_session_path;
    tg_auth_state_t state;
    long long api_id;
    char api_hash[64];
    bool has_api;
};

/* ------------------------------------------------------------------------- */
/* Устройство и отпечаток                                                    */
/* ------------------------------------------------------------------------- */

static void copy_sanitized(char *dst, size_t dst_size, const char *src, size_t len)
{
    size_t out = 0;
    for (size_t i = 0; i < len && out + 1u < dst_size; i++) {
        const unsigned char c = (unsigned char)src[i];
        if (c >= 0x20u && c <= 0x7eu) {
            dst[out++] = (char)c;
        }
    }
    dst[out] = '\0';
}

static void set_version_dots(char *dst, size_t dst_size, const char *src, size_t len)
{
    size_t out = 0;
    for (size_t i = 0; i < len && out + 1u < dst_size; i++) {
        const unsigned char c = (unsigned char)src[i];
        if (c == '_') {
            dst[out++] = '.';
        } else if (c >= 0x20u && c <= 0x7eu) {
            dst[out++] = (char)c;
        }
    }
    dst[out] = '\0';
}

tg_status_t tg_auth_device_fingerprint(tg_auth_device_t *device)
{
    if (device == NULL) {
        return TG_ERR_INVAL;
    }
    char material[TG_AUTH_DEVICE_MODEL_MAX + TG_AUTH_SYSTEM_VERSION_MAX + TG_AUTH_APP_VERSION_MAX +
                  3u];
    const int n = snprintf(material, sizeof(material), "%s\n%s\n%s", device->device_model,
                           device->system_version, device->application_version);
    if (n < 0 || (size_t)n >= sizeof(material)) {
        return TG_ERR_TOOBIG;
    }
    return tg_sha256_hex(material, (size_t)n, device->fingerprint);
}

void tg_auth_device_defaults(tg_auth_device_t *device)
{
    if (device == NULL) {
        return;
    }
    memset(device, 0, sizeof(*device));
    (void)tg_strlcpy(device->device_model, "TGPWA Web", sizeof(device->device_model));
    (void)tg_strlcpy(device->system_version, "Linux", sizeof(device->system_version));
    (void)tg_strlcpy(device->application_version, TG_VERSION_STRING,
                     sizeof(device->application_version));
    (void)tg_strlcpy(device->system_language_code, "en", sizeof(device->system_language_code));
    (void)tg_strlcpy(device->database_directory, "/var/lib/tgpwa/tdlib/db",
                     sizeof(device->database_directory));
    (void)tg_strlcpy(device->files_directory, "/var/lib/tgpwa/tdlib/files",
                     sizeof(device->files_directory));
    device->use_message_database = true;
    device->use_secret_chats = false;
    (void)tg_auth_device_fingerprint(device);
}

tg_status_t tg_auth_device_from_ua(const char *user_agent, tg_auth_device_t *device)
{
    if (device == NULL) {
        return TG_ERR_INVAL;
    }
    if (user_agent == NULL || user_agent[0] == '\0') {
        return TG_OK;
    }

    const char *ua = user_agent;
    bool recognized = false;

    const char *android = strstr(ua, "Android");
    if (android != NULL) {
        const char *v = android + strlen("Android");
        while (*v == ' ') {
            v++;
        }
        const char *ve = v;
        while (*ve != '\0' && *ve != ';' && *ve != ')') {
            ve++;
        }
        char version[32];
        set_version_dots(version, sizeof(version), v, (size_t)(ve - v));
        char full[TG_AUTH_SYSTEM_VERSION_MAX];
        const int n = snprintf(full, sizeof(full), "Android %s", version);
        if (n > 0 && (size_t)n < sizeof(full)) {
            (void)tg_strlcpy(device->system_version, full, sizeof(device->system_version));
        }
        const char *semi = strchr(android, ';');
        if (semi != NULL) {
            const char *m = semi + 1;
            while (*m == ' ') {
                m++;
            }
            const char *me = m;
            while (*me != '\0' && *me != ';' && *me != ')') {
                me++;
            }
            if (me > m) {
                copy_sanitized(device->device_model, sizeof(device->device_model), m,
                               (size_t)(me - m));
            }
        } else {
            (void)tg_strlcpy(device->device_model, "Android", sizeof(device->device_model));
        }
        recognized = true;
    } else if (strstr(ua, "iPhone") != NULL) {
        (void)tg_strlcpy(device->device_model, "iPhone", sizeof(device->device_model));
        const char *p = strstr(ua, "iPhone OS ");
        if (p != NULL) {
            const char *v = p + strlen("iPhone OS ");
            const char *ve = v;
            while (*ve != '\0' && *ve != ' ' && *ve != ')' && *ve != ';') {
                ve++;
            }
            char version[32];
            set_version_dots(version, sizeof(version), v, (size_t)(ve - v));
            char full[TG_AUTH_SYSTEM_VERSION_MAX];
            const int n = snprintf(full, sizeof(full), "iOS %s", version);
            if (n > 0 && (size_t)n < sizeof(full)) {
                (void)tg_strlcpy(device->system_version, full, sizeof(device->system_version));
            }
        } else {
            (void)tg_strlcpy(device->system_version, "iOS", sizeof(device->system_version));
        }
        recognized = true;
    } else if (strstr(ua, "iPad") != NULL) {
        (void)tg_strlcpy(device->device_model, "iPad", sizeof(device->device_model));
        const char *p = strstr(ua, "OS ");
        if (p != NULL) {
            const char *v = p + 3;
            const char *ve = v;
            while (*ve != '\0' && *ve != ' ' && *ve != ')' && *ve != ';') {
                ve++;
            }
            char version[32];
            set_version_dots(version, sizeof(version), v, (size_t)(ve - v));
            char full[TG_AUTH_SYSTEM_VERSION_MAX];
            const int n = snprintf(full, sizeof(full), "iPadOS %s", version);
            if (n > 0 && (size_t)n < sizeof(full)) {
                (void)tg_strlcpy(device->system_version, full, sizeof(device->system_version));
            }
        }
        recognized = true;
    } else if (strstr(ua, "Windows NT") != NULL) {
        const char *p = strstr(ua, "Windows NT");
        const char *pe = p;
        while (*pe != '\0' && *pe != ';' && *pe != ')') {
            pe++;
        }
        copy_sanitized(device->system_version, sizeof(device->system_version), p, (size_t)(pe - p));
        (void)tg_strlcpy(device->device_model, "Windows", sizeof(device->device_model));
        recognized = true;
    } else if (strstr(ua, "Macintosh") != NULL) {
        (void)tg_strlcpy(device->device_model, "Macintosh", sizeof(device->device_model));
        const char *p = strstr(ua, "Mac OS X ");
        if (p != NULL) {
            const char *v = p + strlen("Mac OS X ");
            const char *ve = v;
            while (*ve != '\0' && *ve != ')' && *ve != ';' && *ve != ' ') {
                ve++;
            }
            char version[32];
            set_version_dots(version, sizeof(version), v, (size_t)(ve - v));
            char full[TG_AUTH_SYSTEM_VERSION_MAX];
            const int n = snprintf(full, sizeof(full), "macOS %s", version);
            if (n > 0 && (size_t)n < sizeof(full)) {
                (void)tg_strlcpy(device->system_version, full, sizeof(device->system_version));
            }
        } else {
            (void)tg_strlcpy(device->system_version, "macOS", sizeof(device->system_version));
        }
        recognized = true;
    } else if (strstr(ua, "Linux") != NULL) {
        (void)tg_strlcpy(device->device_model, "Linux", sizeof(device->device_model));
        (void)tg_strlcpy(device->system_version, "Linux", sizeof(device->system_version));
        recognized = true;
    }

    if (!recognized) {
        return TG_ERR_NOTFOUND;
    }
    return tg_auth_device_fingerprint(device);
}

/* ------------------------------------------------------------------------- */
/* session.json                                                              */
/* ------------------------------------------------------------------------- */

static bool mode_is_private(mode_t mode)
{
    return (mode & 077u) == 0;
}

tg_status_t tg_auth_device_load(const char *path, tg_auth_device_t *device)
{
    if (path == NULL || device == NULL) {
        return TG_ERR_INVAL;
    }
    const int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return TG_ERR_IO;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (size_t)st.st_size >= TG_AUTH_SESSION_MAX) {
        (void)close(fd);
        return TG_ERR_FORMAT;
    }
    if (!mode_is_private(st.st_mode)) {
        (void)close(fd);
        return TG_ERR_AUTH;
    }
    char buf[TG_AUTH_SESSION_MAX];
    const ssize_t got = read(fd, buf, sizeof(buf) - 1u);
    (void)close(fd);
    if (got <= 0 || (size_t)got != (size_t)st.st_size) {
        return TG_ERR_IO;
    }
    buf[got] = '\0';

    tg_json_doc_t doc;
    tg_json_value_t *root = NULL;
    if (tg_json_parse(&doc, buf, (size_t)got, &root) != TG_OK || root == NULL ||
        root->type != TG_JSON_OBJECT) {
        return TG_ERR_FORMAT;
    }

    tg_str_t magic;
    const tg_json_value_t *magic_v = tg_json_get(root, "magic");
    if (magic_v == NULL || !tg_json_string(magic_v, &magic) ||
        !tg_str_eq_cstr(magic, TG_AUTH_SESSION_MAGIC)) {
        return TG_ERR_FORMAT;
    }

    tg_auth_device_t loaded;
    memset(&loaded, 0, sizeof(loaded));
    struct {
        const char *key;
        char *dst;
        size_t size;
    } strings[] = {
        { "device_model", loaded.device_model, sizeof(loaded.device_model) },
        { "system_version", loaded.system_version, sizeof(loaded.system_version) },
        { "application_version", loaded.application_version, sizeof(loaded.application_version) },
        { "system_language_code", loaded.system_language_code,
          sizeof(loaded.system_language_code) },
        { "database_directory", loaded.database_directory, sizeof(loaded.database_directory) },
        { "files_directory", loaded.files_directory, sizeof(loaded.files_directory) },
        { "fingerprint", loaded.fingerprint, sizeof(loaded.fingerprint) },
    };
    for (size_t i = 0; i < TG_ARRAY_LEN(strings); i++) {
        tg_str_t raw;
        size_t out_len = 0;
        const tg_json_value_t *v = tg_json_get(root, strings[i].key);
        if (v == NULL || !tg_json_string(v, &raw) ||
            tg_json_decode_string(raw, strings[i].dst, strings[i].size, &out_len) != TG_OK ||
            out_len == 0) {
            return TG_ERR_FORMAT;
        }
    }
    const tg_json_value_t *msg_v = tg_json_get(root, "use_message_database");
    if (msg_v != NULL) {
        (void)tg_json_bool_value(msg_v, &loaded.use_message_database);
    }
    const tg_json_value_t *secret_v = tg_json_get(root, "use_secret_chats");
    if (secret_v != NULL) {
        (void)tg_json_bool_value(secret_v, &loaded.use_secret_chats);
    }

    if (!tg_path_is_safe(tg_str(loaded.database_directory)) ||
        !tg_path_is_safe(tg_str(loaded.files_directory))) {
        return TG_ERR_FORMAT;
    }

    char expected[TG_AUTH_FP_HEX];
    tg_auth_device_t check = loaded;
    if (tg_auth_device_fingerprint(&check) != TG_OK) {
        return TG_ERR_FORMAT;
    }
    (void)tg_strlcpy(expected, check.fingerprint, sizeof(expected));
    if (!tg_constant_time_eq(expected, loaded.fingerprint, 64u)) {
        return TG_ERR_SIG;
    }

    *device = loaded;
    return TG_OK;
}

tg_status_t tg_auth_device_save(const char *path, const tg_auth_device_t *device)
{
    if (path == NULL || device == NULL) {
        return TG_ERR_INVAL;
    }
    char escaped_model[TG_AUTH_ESCAPED_MAX];
    char escaped_system[TG_AUTH_ESCAPED_MAX];
    char escaped_app[TG_AUTH_ESCAPED_MAX];
    char escaped_lang[TG_AUTH_ESCAPED_MAX];
    char escaped_db[TG_AUTH_ESCAPED_MAX];
    char escaped_files[TG_AUTH_ESCAPED_MAX];
    if (tg_json_escape(device->device_model, strlen(device->device_model), escaped_model,
                       sizeof(escaped_model)) != TG_OK ||
        tg_json_escape(device->system_version, strlen(device->system_version), escaped_system,
                       sizeof(escaped_system)) != TG_OK ||
        tg_json_escape(device->application_version, strlen(device->application_version),
                       escaped_app, sizeof(escaped_app)) != TG_OK ||
        tg_json_escape(device->system_language_code, strlen(device->system_language_code),
                       escaped_lang, sizeof(escaped_lang)) != TG_OK ||
        tg_json_escape(device->database_directory, strlen(device->database_directory), escaped_db,
                       sizeof(escaped_db)) != TG_OK ||
        tg_json_escape(device->files_directory, strlen(device->files_directory), escaped_files,
                       sizeof(escaped_files)) != TG_OK) {
        return TG_ERR_TOOBIG;
    }

    char json[TG_AUTH_SESSION_MAX];
    const int n =
        snprintf(json, sizeof(json),
                 "{\"magic\":\"%s\",\"device_model\":%s,\"system_version\":%s,"
                 "\"application_version\":%s,\"system_language_code\":%s,"
                 "\"database_directory\":%s,\"files_directory\":%s,"
                 "\"use_message_database\":%s,\"use_secret_chats\":%s,\"fingerprint\":\"%s\"}\n",
                 TG_AUTH_SESSION_MAGIC, escaped_model, escaped_system, escaped_app, escaped_lang,
                 escaped_db, escaped_files, device->use_message_database ? "true" : "false",
                 device->use_secret_chats ? "true" : "false", device->fingerprint);
    if (n < 0 || (size_t)n >= sizeof(json)) {
        return TG_ERR_TOOBIG;
    }

    char tmp[TG_AUTH_PATH_MAX + 8u];
    const int tn = snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    if (tn < 0 || (size_t)tn >= sizeof(tmp)) {
        return TG_ERR_TOOBIG;
    }
    (void)unlink(tmp);
    const int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) {
        return TG_ERR_IO;
    }
    size_t off = 0;
    bool ok = true;
    while (off < (size_t)n) {
        const ssize_t w = write(fd, json + off, (size_t)n - off);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            ok = false;
            break;
        }
        off += (size_t)w;
    }
    if (ok && fsync(fd) != 0) {
        ok = false;
    }
    if (close(fd) != 0) {
        ok = false;
    }
    if (!ok || rename(tmp, path) != 0) {
        (void)unlink(tmp);
        return TG_ERR_IO;
    }
    return TG_OK;
}

/* ------------------------------------------------------------------------- */
/* Состояния                                                                 */
/* ------------------------------------------------------------------------- */

tg_auth_state_t tg_auth_state_from_tdlib(const char *type)
{
    if (type == NULL) {
        return TG_AUTH_STATE_UNKNOWN;
    }
    if (strcmp(type, "authorizationStateClosed") == 0) {
        return TG_AUTH_STATE_CLOSED;
    }
    if (strcmp(type, "authorizationStateWaitTdlibParameters") == 0) {
        return TG_AUTH_STATE_WAIT_PARAMS;
    }
    if (strcmp(type, "authorizationStateWaitPhoneNumber") == 0) {
        return TG_AUTH_STATE_WAIT_PHONE;
    }
    if (strcmp(type, "authorizationStateWaitCode") == 0) {
        return TG_AUTH_STATE_WAIT_CODE;
    }
    if (strcmp(type, "authorizationStateWaitPassword") == 0) {
        return TG_AUTH_STATE_WAIT_PASSWORD;
    }
    if (strcmp(type, "authorizationStateWaitRegistration") == 0) {
        return TG_AUTH_STATE_WAIT_REGISTRATION;
    }
    if (strcmp(type, "authorizationStateWaitOtherDeviceConfirmation") == 0) {
        return TG_AUTH_STATE_WAIT_OTHER_DEVICE;
    }
    if (strcmp(type, "authorizationStateReady") == 0) {
        return TG_AUTH_STATE_READY;
    }
    if (strcmp(type, "authorizationStateLoggingOut") == 0) {
        return TG_AUTH_STATE_LOGGING_OUT;
    }
    return TG_AUTH_STATE_UNKNOWN;
}

const char *tg_auth_state_name(tg_auth_state_t state)
{
    switch (state) {
    case TG_AUTH_STATE_CLOSED:
        return "closed";
    case TG_AUTH_STATE_WAIT_PARAMS:
        return "waitTdlibParameters";
    case TG_AUTH_STATE_WAIT_PHONE:
        return "waitPhoneNumber";
    case TG_AUTH_STATE_WAIT_CODE:
        return "waitCode";
    case TG_AUTH_STATE_WAIT_PASSWORD:
        return "waitPassword";
    case TG_AUTH_STATE_WAIT_REGISTRATION:
        return "waitRegistration";
    case TG_AUTH_STATE_WAIT_OTHER_DEVICE:
        return "waitOtherDeviceConfirmation";
    case TG_AUTH_STATE_READY:
        return "ready";
    case TG_AUTH_STATE_LOGGING_OUT:
        return "loggingOut";
    case TG_AUTH_STATE_UNKNOWN:
    default:
        return "unknown";
    }
}

const char *tg_auth_state_tdlib_name(tg_auth_state_t state)
{
    switch (state) {
    case TG_AUTH_STATE_CLOSED:
        return "authorizationStateClosed";
    case TG_AUTH_STATE_WAIT_PARAMS:
        return "authorizationStateWaitTdlibParameters";
    case TG_AUTH_STATE_WAIT_PHONE:
        return "authorizationStateWaitPhoneNumber";
    case TG_AUTH_STATE_WAIT_CODE:
        return "authorizationStateWaitCode";
    case TG_AUTH_STATE_WAIT_PASSWORD:
        return "authorizationStateWaitPassword";
    case TG_AUTH_STATE_WAIT_REGISTRATION:
        return "authorizationStateWaitRegistration";
    case TG_AUTH_STATE_WAIT_OTHER_DEVICE:
        return "authorizationStateWaitOtherDeviceConfirmation";
    case TG_AUTH_STATE_READY:
        return "authorizationStateReady";
    case TG_AUTH_STATE_LOGGING_OUT:
        return "authorizationStateLoggingOut";
    case TG_AUTH_STATE_UNKNOWN:
    default:
        return "authorizationStateUnknown";
    }
}

/* ------------------------------------------------------------------------- */
/* Контекст                                                                  */
/* ------------------------------------------------------------------------- */

tg_auth_t *tg_auth_create(const tg_auth_device_t *device, bool device_locked)
{
    tg_auth_t *auth = calloc(1, sizeof(*auth));
    if (auth == NULL) {
        return NULL;
    }
    if (device != NULL) {
        auth->device = *device;
    } else {
        tg_auth_device_defaults(&auth->device);
    }
    if (auth->device.fingerprint[0] == '\0') {
        (void)tg_auth_device_fingerprint(&auth->device);
    }
    auth->device_locked = device_locked;
    auth->state = TG_AUTH_STATE_UNKNOWN;
    return auth;
}

void tg_auth_destroy(tg_auth_t *auth)
{
    if (auth == NULL) {
        return;
    }
    tg_secure_zero(auth->api_hash, sizeof(auth->api_hash));
    free(auth);
}

void tg_auth_set_api(tg_auth_t *auth, long long api_id, const char *api_hash)
{
    if (auth == NULL) {
        return;
    }
    tg_secure_zero(auth->api_hash, sizeof(auth->api_hash));
    auth->api_id = api_id;
    auth->has_api = false;
    if (api_id > 0 && api_hash != NULL && api_hash[0] != '\0') {
        (void)tg_strlcpy(auth->api_hash, api_hash, sizeof(auth->api_hash));
        auth->has_api = true;
    }
}

void tg_auth_set_session_path(tg_auth_t *auth, const char *path)
{
    if (auth == NULL) {
        return;
    }
    auth->has_session_path = false;
    if (path != NULL && path[0] != '\0') {
        (void)tg_strlcpy(auth->session_path, path, sizeof(auth->session_path));
        auth->has_session_path = true;
    }
}

tg_auth_state_t tg_auth_state(const tg_auth_t *auth)
{
    return (auth != NULL) ? auth->state : TG_AUTH_STATE_UNKNOWN;
}

const tg_auth_device_t *tg_auth_device(const tg_auth_t *auth)
{
    return (auth != NULL) ? &auth->device : NULL;
}

bool tg_auth_method_allowed(const tg_auth_t *auth, const char *method)
{
    if (auth == NULL || method == NULL) {
        return true;
    }
    if (strcmp(method, "getAuthorizationState") == 0) {
        return true;
    }
    switch (auth->state) {
    case TG_AUTH_STATE_WAIT_PARAMS:
        return strcmp(method, "setTdlibParameters") == 0;
    case TG_AUTH_STATE_WAIT_PHONE:
        return strcmp(method, "setAuthenticationPhoneNumber") == 0;
    case TG_AUTH_STATE_WAIT_CODE:
        return strcmp(method, "checkAuthenticationCode") == 0 ||
               strcmp(method, "resendAuthenticationCode") == 0;
    case TG_AUTH_STATE_WAIT_PASSWORD:
        return strcmp(method, "checkAuthenticationPassword") == 0;
    case TG_AUTH_STATE_WAIT_REGISTRATION:
        return strcmp(method, "checkAuthenticationCode") == 0;
    case TG_AUTH_STATE_READY:
        return true;
    case TG_AUTH_STATE_CLOSED:
    case TG_AUTH_STATE_WAIT_OTHER_DEVICE:
    case TG_AUTH_STATE_LOGGING_OUT:
    case TG_AUTH_STATE_UNKNOWN:
    default:
        return false;
    }
}

tg_status_t tg_auth_observe_user_agent(tg_auth_t *auth, const char *user_agent)
{
    if (auth == NULL) {
        return TG_ERR_INVAL;
    }
    if (auth->device_locked || auth->ua_applied || user_agent == NULL || user_agent[0] == '\0') {
        return TG_OK;
    }
    tg_auth_device_t device = auth->device;
    const tg_status_t st = tg_auth_device_from_ua(user_agent, &device);
    if (st != TG_OK) {
        return st;
    }
    auth->device = device;
    auth->ua_applied = true;
    if (auth->has_session_path) {
        const tg_status_t save = tg_auth_device_save(auth->session_path, &auth->device);
        if (save != TG_OK) {
            TG_LOG_WARN("session.json не сохранён (%s): устройство зафиксировано в памяти",
                        tg_status_str(save));
        }
    }
    return TG_OK;
}

tg_status_t tg_auth_build_parameters(const tg_auth_t *auth, char *out, size_t out_size,
                                     size_t *out_len)
{
    if (auth == NULL || out == NULL || out_len == NULL || out_size == 0) {
        return TG_ERR_INVAL;
    }
    char esc_model[TG_AUTH_ESCAPED_MAX];
    char esc_system[TG_AUTH_ESCAPED_MAX];
    char esc_app[TG_AUTH_ESCAPED_MAX];
    char esc_lang[TG_AUTH_ESCAPED_MAX];
    char esc_db[TG_AUTH_ESCAPED_MAX];
    char esc_files[TG_AUTH_ESCAPED_MAX];
    char esc_hash[TG_AUTH_ESCAPED_MAX];
    const tg_auth_device_t *device = &auth->device;
    if (tg_json_escape(device->device_model, strlen(device->device_model), esc_model,
                       sizeof(esc_model)) != TG_OK ||
        tg_json_escape(device->system_version, strlen(device->system_version), esc_system,
                       sizeof(esc_system)) != TG_OK ||
        tg_json_escape(device->application_version, strlen(device->application_version), esc_app,
                       sizeof(esc_app)) != TG_OK ||
        tg_json_escape(device->system_language_code, strlen(device->system_language_code), esc_lang,
                       sizeof(esc_lang)) != TG_OK ||
        tg_json_escape(device->database_directory, strlen(device->database_directory), esc_db,
                       sizeof(esc_db)) != TG_OK ||
        tg_json_escape(device->files_directory, strlen(device->files_directory), esc_files,
                       sizeof(esc_files)) != TG_OK ||
        tg_json_escape(auth->api_hash, strlen(auth->api_hash), esc_hash, sizeof(esc_hash)) !=
            TG_OK) {
        return TG_ERR_TOOBIG;
    }

    const int n = snprintf(
        out, out_size,
        "{\"@type\":\"setTdlibParameters\",\"database_directory\":%s,\"files_directory\":%s,"
        "\"use_message_database\":%s,\"use_secret_chats\":%s,\"api_id\":%lld,"
        "\"api_hash\":%s,\"system_language_code\":%s,\"device_model\":%s,"
        "\"system_version\":%s,\"application_version\":%s,\"enable_storage_optimizer\":true,"
        "\"ignore_file_names\":false}",
        esc_db, esc_files, device->use_message_database ? "true" : "false",
        device->use_secret_chats ? "true" : "false", auth->api_id, esc_hash, esc_lang, esc_model,
        esc_system, esc_app);
    if (n < 0 || (size_t)n >= out_size) {
        return TG_ERR_TOOBIG;
    }
    *out_len = (size_t)n;
    return TG_OK;
}

tg_auth_update_t tg_auth_apply_update(tg_auth_t *auth, const char *json, size_t len,
                                      char *params_out, size_t params_size, size_t *params_len)
{
    if (auth == NULL || json == NULL || len == 0) {
        return TG_AUTH_UPDATE_NONE;
    }
    tg_json_doc_t doc;
    tg_json_value_t *root = NULL;
    if (tg_json_parse(&doc, json, len, &root) != TG_OK || root == NULL ||
        root->type != TG_JSON_OBJECT) {
        return TG_AUTH_UPDATE_NONE;
    }
    tg_str_t type_raw;
    const tg_json_value_t *type_v = tg_json_get(root, "@type");
    if (type_v == NULL || !tg_json_string(type_v, &type_raw) ||
        !tg_str_eq_cstr(type_raw, "updateAuthorizationState")) {
        return TG_AUTH_UPDATE_NONE;
    }
    const tg_json_value_t *state_v = tg_json_get(root, "authorization_state");
    if (state_v == NULL || state_v->type != TG_JSON_OBJECT) {
        return TG_AUTH_UPDATE_NONE;
    }
    tg_str_t state_type;
    const tg_json_value_t *inner = tg_json_get(state_v, "@type");
    if (inner == NULL || !tg_json_string(inner, &state_type)) {
        return TG_AUTH_UPDATE_NONE;
    }
    char type[64];
    size_t type_len = 0;
    if (tg_json_decode_string(state_type, type, sizeof(type), &type_len) != TG_OK ||
        type_len == 0) {
        return TG_AUTH_UPDATE_NONE;
    }

    auth->state = tg_auth_state_from_tdlib(type);
    TG_LOG_INFO("TDLib auth: %s", tg_auth_state_name(auth->state));

    if (auth->state == TG_AUTH_STATE_WAIT_PARAMS && auth->has_api && params_out != NULL &&
        params_size > 0 && params_len != NULL) {
        if (tg_auth_build_parameters(auth, params_out, params_size, params_len) == TG_OK) {
            return TG_AUTH_UPDATE_PARAMETERS;
        }
    }
    return TG_AUTH_UPDATE_STATE;
}

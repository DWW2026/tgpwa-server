/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_AUTH_H
#define TGPWA_AUTH_H

#include "tgpwa/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Авторизация TDLib и отпечаток устройства.
 *
 * Устройство фиксируется один раз: из session.json (0600) либо по первому
 * User-Agent браузера. Отпечаток — sha256 от модели/ОС/версии приложения;
 * при рестарте он берётся из session.json, чтобы Telegram не считал вход
 * новым устройством. Состояния TDLib (`authorizationState*`) транслируются
 * в WS как событие `authState`, а методы авторизации допускаются только в
 * соответствующем состоянии. */

#define TG_AUTH_DEVICE_MODEL_MAX 64u
#define TG_AUTH_SYSTEM_VERSION_MAX 48u
#define TG_AUTH_APP_VERSION_MAX 32u
#define TG_AUTH_LANG_MAX 16u
#define TG_AUTH_PATH_MAX 256u
#define TG_AUTH_FP_HEX 65u

typedef enum {
    TG_AUTH_STATE_CLOSED = 0,
    TG_AUTH_STATE_WAIT_PARAMS,
    TG_AUTH_STATE_WAIT_PHONE,
    TG_AUTH_STATE_WAIT_CODE,
    TG_AUTH_STATE_WAIT_PASSWORD,
    TG_AUTH_STATE_WAIT_REGISTRATION,
    TG_AUTH_STATE_WAIT_OTHER_DEVICE,
    TG_AUTH_STATE_READY,
    TG_AUTH_STATE_LOGGING_OUT,
    TG_AUTH_STATE_UNKNOWN
} tg_auth_state_t;

typedef struct {
    char device_model[TG_AUTH_DEVICE_MODEL_MAX];
    char system_version[TG_AUTH_SYSTEM_VERSION_MAX];
    char application_version[TG_AUTH_APP_VERSION_MAX];
    char system_language_code[TG_AUTH_LANG_MAX];
    char database_directory[TG_AUTH_PATH_MAX];
    char files_directory[TG_AUTH_PATH_MAX];
    bool use_message_database;
    bool use_secret_chats;
    char fingerprint[TG_AUTH_FP_HEX];
} tg_auth_device_t;

typedef struct tg_auth tg_auth_t;

/* Этап обновления, полученного от TDLib. */
typedef enum {
    TG_AUTH_UPDATE_NONE = 0,   /* не authorizationState */
    TG_AUTH_UPDATE_STATE,      /* состояние изменилось */
    TG_AUTH_UPDATE_PARAMETERS  /* нужно отправить setTdlibParameters */
} tg_auth_update_t;

/* Значения по умолчанию + пересчитанный отпечаток. */
void tg_auth_device_defaults(tg_auth_device_t *device);

/* Разбирает User-Agent браузера в device_model/system_version и пересчитывает
 * отпечаток. NULL/пустой UA оставляет значения по умолчанию. */
tg_status_t tg_auth_device_from_ua(const char *user_agent, tg_auth_device_t *device);

/* Пересчитывает fingerprint (sha256 от модели/ОС/версии приложения). */
tg_status_t tg_auth_device_fingerprint(tg_auth_device_t *device);

/* session.json: атомарная запись, права 0600; при загрузке проверяются магия,
 * права и совпадение отпечатка. */
tg_status_t tg_auth_device_load(const char *path, tg_auth_device_t *device);
tg_status_t tg_auth_device_save(const char *path, const tg_auth_device_t *device);

tg_auth_state_t tg_auth_state_from_tdlib(const char *type);
const char *tg_auth_state_name(tg_auth_state_t state);
/* Имя в нотации TDLib: "authorizationStateReady" и т.п. */
const char *tg_auth_state_tdlib_name(tg_auth_state_t state);

/* device_locked == true — session.json уже задаёт устройство, User-Agent его
 * не меняет. */
tg_auth_t *tg_auth_create(const tg_auth_device_t *device, bool device_locked);
void tg_auth_destroy(tg_auth_t *auth);

void tg_auth_set_api(tg_auth_t *auth, long long api_id, const char *api_hash);
void tg_auth_set_session_path(tg_auth_t *auth, const char *path);

tg_auth_state_t tg_auth_state(const tg_auth_t *auth);
const tg_auth_device_t *tg_auth_device(const tg_auth_t *auth);

/* Разрешён ли метод в текущем состоянии (NULL auth — разрешено всё). */
bool tg_auth_method_allowed(const tg_auth_t *auth, const char *method);

/* Первый User-Agent фиксирует устройство и сохраняет session.json. */
tg_status_t tg_auth_observe_user_agent(tg_auth_t *auth, const char *user_agent);

/* Готовый JSON setTdlibParameters (без @extra). */
tg_status_t tg_auth_build_parameters(const tg_auth_t *auth, char *out, size_t out_size,
                                     size_t *out_len);

/* Разбирает updateAuthorizationState. Если требуется setTdlibParameters,
 * заполняет params_out и возвращает TG_AUTH_UPDATE_PARAMETERS. */
tg_auth_update_t tg_auth_apply_update(tg_auth_t *auth, const char *json, size_t len,
                                      char *params_out, size_t params_size, size_t *params_len);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_AUTH_H */

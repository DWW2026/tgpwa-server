/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_LICENSE_CLIENT_H
#define TGPWA_LICENSE_CLIENT_H

#include "tgpwa/common.h"
#include "tgpwa/crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Клиент сервера лицензий (протокол v1, docs/protocol-license.md).
 *
 * Транспорт (HTTPS + mTLS) передаётся извне колбэком: модуль не тащит
 * TLS-библиотеку и легко тестируется mock-транспортом. Вся разобранная
 * аренда хранится в tg_license_state_t, которую вызывающий может разместить
 * в mlock-памяти; на диск состояние пишется только зашифрованным. */

#define TG_LICENSE_URL_MAX 256u
#define TG_LICENSE_CERT_HEX_LEN 65u
#define TG_LICENSE_UUID_LEN 37u
#define TG_LICENSE_TS_LEN 21u /* "YYYY-MM-DDTHH:MM:SSZ" + NUL */
#define TG_LICENSE_STATUS_LEN 16u
#define TG_LICENSE_API_MODE_LEN 16u
#define TG_LICENSE_API_HASH_LEN 33u
#define TG_LICENSE_BUNDLE_VERSION_LEN 32u
#define TG_LICENSE_SHA256_HEX_LEN 65u
#define TG_LICENSE_RECEIPT_JSON_MAX 512u
#define TG_LICENSE_RECEIPT_SIG_MAX 128u
#define TG_LICENSE_EMERGENCY_JSON_MAX 4096u
#define TG_LICENSE_RESPONSE_MAX (64u * 1024u)
#define TG_LICENSE_STATE_MAX (16u * 1024u)
#define TG_LICENSE_GRACE_DAYS 14
#define TG_LICENSE_STATE_MAGIC "TGLS1"
#define TG_LICENSE_STATE_MAGIC_LEN 5u
#define TG_LICENSE_STATE_AAD "tgpwa-license-state-v1"

typedef enum {
    TG_LICENSE_MODE_ACTIVE = 0, /* active/trial: полный режим */
    TG_LICENSE_MODE_GRACE,      /* сервер недоступен/срок истёк, но grace идёт */
    TG_LICENSE_MODE_READONLY,   /* grace истёк: только чтение истории */
    TG_LICENSE_MODE_UNKNOWN     /* состояния нет */
} tg_license_mode_t;

typedef struct {
    char instance_id[TG_LICENSE_UUID_LEN];
    char status[TG_LICENSE_STATUS_LEN];
    char api_mode[TG_LICENSE_API_MODE_LEN]; /* "default" | "custom" */
    char trial_ends_at[TG_LICENSE_TS_LEN];
    char paid_until[TG_LICENSE_TS_LEN];
    char grace_until[TG_LICENSE_TS_LEN];
    int64_t api_id;
    char api_hash[TG_LICENSE_API_HASH_LEN];
    char bundle_version[TG_LICENSE_BUNDLE_VERSION_LEN];
    char bundle_sha256[TG_LICENSE_SHA256_HEX_LEN];
    uint64_t bundle_size;
    char receipt_json[TG_LICENSE_RECEIPT_JSON_MAX];
    char receipt_sig[TG_LICENSE_RECEIPT_SIG_MAX];
    char emergency_json[TG_LICENSE_EMERGENCY_JSON_MAX];
    uint64_t emergency_version;
    char emergency_expires_at[TG_LICENSE_TS_LEN];
    int64_t last_lease_at; /* unix seconds, 0 — аренды ещё не было */
    bool valid;
} tg_license_state_t;

/* Выполняет HTTPS-запрос с клиентским сертификатом и возвращает тело ответа
 * (NUL-терминированное). content_type всегда "application/json". */
typedef tg_status_t (*tg_license_transport_fn)(void *user, const char *method, const char *url,
                                               const char *content_type, const uint8_t *body,
                                               size_t body_len, char *resp, size_t resp_size,
                                               size_t *resp_len);

typedef struct {
    char base_url[TG_LICENSE_URL_MAX];
    char cert_sha256[TG_LICENSE_CERT_HEX_LEN];
    char instance_id[TG_LICENSE_UUID_LEN];
    char api_mode[TG_LICENSE_API_MODE_LEN]; /* отправляется в register */
    uint8_t root_pubkey[TG_ED25519_PK_LEN];
    bool have_root_pubkey;
    tg_license_transport_fn transport;
    void *transport_user;
} tg_license_client_t;

void tg_license_state_clear(tg_license_state_t *state);
tg_license_mode_t tg_license_mode(const tg_license_state_t *state, int64_t now_unix);
const char *tg_license_mode_name(tg_license_mode_t mode);

/* base_url вида "https://lic.example.com:8443"; cert_sha256 — 64 hex-символа. */
tg_status_t tg_license_client_init(tg_license_client_t *client, const char *base_url,
                                   const char *cert_sha256);
void tg_license_client_set_transport(tg_license_client_t *client, tg_license_transport_fn fn,
                                     void *user);
tg_status_t tg_license_client_set_root_pubkey(tg_license_client_t *client,
                                              const uint8_t pk[TG_ED25519_PK_LEN]);
void tg_license_client_set_instance(tg_license_client_t *client, const char *instance_id);

/* Режим api_id, который уйдёт в register: "default" или "custom". */
void tg_license_client_set_api_mode(tg_license_client_t *client, const char *api_mode);

/* Разбор payload ответа lease/heartbeat/import. Если require_full, обязательны
 * instance_id и status (lease/import); иначе отсутствующие поля сохраняются.
 * emergency_list применяется только если version новее сохранённой, подпись
 * проверяется root-ключом (если он задан), expires_at должен быть в будущем. */
tg_status_t tg_license_apply_lease(tg_license_client_t *client, tg_license_state_t *state,
                                   const char *json, size_t len, int64_t now_unix);

/* Проверка квитанции делегационным ключом сервера. */
tg_status_t tg_license_verify_receipt(const uint8_t server_pubkey[TG_ED25519_PK_LEN],
                                      const char *receipt_json, const char *receipt_sig_b64);

tg_status_t tg_license_register(tg_license_client_t *client, tg_license_state_t *state,
                                uint64_t telegram_id, const char *phone_hash, int64_t now_unix);
tg_status_t tg_license_lease(tg_license_client_t *client, tg_license_state_t *state,
                             const char *bundle_channel, int64_t now_unix);
tg_status_t tg_license_heartbeat(tg_license_client_t *client, tg_license_state_t *state,
                                 const char *bundle_channel, int64_t now_unix);
tg_status_t tg_license_import(tg_license_client_t *client, tg_license_state_t *state,
                              int64_t now_unix);

/* POST /v1/payments/history: возвращает сырой payload ответа
 * {"payments":[...]} (NUL-терминированный). Требует заполненный instance_id
 * в client (tg_license_client_set_instance). */
tg_status_t tg_license_payments_history(tg_license_client_t *client,
                                        const tg_license_state_t *state, char *out,
                                        size_t out_size, size_t *out_len, int64_t now_unix);

/* Шифрованное состояние: файл = magic || nonce(12) || AEAD(plain), права 0600,
 * запись атомарная (tmp + rename). */
tg_status_t tg_license_state_save(const char *path, const uint8_t key[TG_AEAD_KEY_LEN],
                                  const tg_license_state_t *state);
tg_status_t tg_license_state_load(const char *path, const uint8_t key[TG_AEAD_KEY_LEN],
                                  tg_license_state_t *state);

/* Бандл PWA в RAM: копия в mlock-памяти, sha256 сверяется с манифестом. */
typedef struct {
    uint8_t *data;
    size_t len;
    char version[TG_LICENSE_BUNDLE_VERSION_LEN];
} tg_license_bundle_t;

tg_status_t tg_license_bundle_store(tg_license_bundle_t *bundle, const uint8_t *data, size_t len,
                                    const char *version, const char *sha256_hex);
void tg_license_bundle_clear(tg_license_bundle_t *bundle);

/* Утилиты, нужные и серверу, и тестам. */
void tg_license_format_time(int64_t unix_sec, char out[TG_LICENSE_TS_LEN]);
bool tg_license_is_hex(const char *s, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_LICENSE_CLIENT_H */

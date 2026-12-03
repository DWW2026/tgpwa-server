/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_API_CREDENTIALS_H
#define TGPWA_API_CREDENTIALS_H

#include "tgpwa/common.h"
#include "tgpwa/crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Режим api_id инстанса.
 *
 * default — общие ключи проекта: выдаются сервером лицензий в lease,
 *           действуют антиспам-лимиты и trial/оплата.
 * custom  — собственные api_id/api_hash пользователя: хранятся только
 *           локально в зашифрованном файле, лицензия бесплатна, лимиты сняты.
 * Секреты не попадают в логи, ps и lease-состояние. */

#define TG_API_CRED_MAGIC "TGAPI1"
#define TG_API_CRED_MAGIC_LEN 6u
#define TG_API_CRED_AAD "tgpwa-api-credentials-v1"
#define TG_API_HASH_HEX_LEN 33u
#define TG_API_CRED_PLAIN_MAX 128u

typedef enum {
    TG_API_MODE_DEFAULT = 0,
    TG_API_MODE_CUSTOM = 1
} tg_api_mode_t;

typedef struct {
    int64_t api_id;
    char api_hash[TG_API_HASH_HEX_LEN];
} tg_api_credentials_t;

const char *tg_api_mode_name(tg_api_mode_t mode);

/* "default"/"custom" (регистр не важен). false — неизвестное значение. */
bool tg_api_mode_parse(const char *text, tg_api_mode_t *out);

void tg_api_credentials_clear(tg_api_credentials_t *cred);

/* api_id > 0 и api_hash — ровно 32 hex-символа. */
bool tg_api_credentials_valid(const tg_api_credentials_t *cred);

/* Файл: "TGAPI1" || nonce(12) || AES-256-GCM(plain, AAD TG_API_CRED_AAD),
 * права 0600, атомарная запись (tmp + fsync + rename). Ключ — тот же, что у
 * license_state.bin. */
tg_status_t tg_api_credentials_save(const char *path, const uint8_t key[TG_AEAD_KEY_LEN],
                                    const tg_api_credentials_t *cred);
tg_status_t tg_api_credentials_load(const char *path, const uint8_t key[TG_AEAD_KEY_LEN],
                                    tg_api_credentials_t *cred);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_API_CREDENTIALS_H */

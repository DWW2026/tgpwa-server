/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_CRYPTO_H
#define TGPWA_CRYPTO_H

#include "tgpwa/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* --- Ed25519: подписи делегаций, квитанций, манифестов бандлов ---------------- */

typedef struct {
    uint8_t sk[32]; /* seed (закрытый ключ в терминах Ed25519) */
    uint8_t pk[32];
} tg_ed25519_keypair_t;

#define TG_ED25519_SK_LEN 32u
#define TG_ED25519_PK_LEN 32u
#define TG_ED25519_SIG_LEN 64u

tg_status_t tg_ed25519_keygen(tg_ed25519_keypair_t *kp);
tg_status_t tg_ed25519_from_seed(const uint8_t seed[TG_ED25519_SK_LEN], tg_ed25519_keypair_t *kp);

tg_status_t tg_ed25519_sign(const uint8_t sk[TG_ED25519_SK_LEN], const void *msg, size_t len,
                            uint8_t sig[TG_ED25519_SIG_LEN]);
bool tg_ed25519_verify(const uint8_t pk[TG_ED25519_PK_LEN], const void *msg, size_t len,
                       const uint8_t sig[TG_ED25519_SIG_LEN]);

/* Зануление секрета, устойчивое к оптимизациям компилятора. */
void tg_secure_zero(void *p, size_t len);

/* --- AEAD: AES-256-GCM для api_hash в БД и license_state.bin ----------------- */

#define TG_AEAD_KEY_LEN 32u
#define TG_AEAD_NONCE_LEN 12u
#define TG_AEAD_TAG_LEN 16u

/* out = ciphertext(pt_len) || tag(16). Требуется out_size >= pt_len + 16. */
tg_status_t tg_aead_seal(const uint8_t key[TG_AEAD_KEY_LEN], const uint8_t nonce[TG_AEAD_NONCE_LEN],
                         const void *aad, size_t aad_len, const void *plain, size_t plain_len,
                         uint8_t *out, size_t out_size, size_t *out_len);

tg_status_t tg_aead_open(const uint8_t key[TG_AEAD_KEY_LEN], const uint8_t nonce[TG_AEAD_NONCE_LEN],
                         const void *aad, size_t aad_len, const uint8_t *in, size_t in_len,
                         uint8_t *out, size_t out_size, size_t *out_len);

/* Ключ из пароля: scrypt (N=2^15, r=8, p=1). Для шифрования локального состояния. */
tg_status_t tg_aead_key_from_password(const char *password, const uint8_t salt[16],
                                      uint8_t key[TG_AEAD_KEY_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_CRYPTO_H */

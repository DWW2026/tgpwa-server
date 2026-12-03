/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/crypto.h"

#include <limits.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <string.h>

/* scrypt-параметры: компромисс между стойкостью и временем на слабом VPS. */
#define TG_SCRYPT_N (1u << 15)
#define TG_SCRYPT_R 8u
#define TG_SCRYPT_P 1u
#define TG_SCRYPT_MAXMEM (64u * 1024u * 1024u)

void tg_secure_zero(void *p, size_t len)
{
    if (p != NULL && len > 0) {
        OPENSSL_cleanse(p, len);
    }
}

tg_status_t tg_ed25519_from_seed(const uint8_t seed[TG_ED25519_SK_LEN], tg_ed25519_keypair_t *kp)
{
    if (seed == NULL || kp == NULL) {
        return TG_ERR_INVAL;
    }
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, TG_ED25519_SK_LEN);
    if (pkey == NULL) {
        return TG_ERR_IO;
    }

    size_t pk_len = TG_ED25519_PK_LEN;
    const int ok = EVP_PKEY_get_raw_public_key(pkey, kp->pk, &pk_len);
    EVP_PKEY_free(pkey);
    if (ok != 1 || pk_len != TG_ED25519_PK_LEN) {
        return TG_ERR_IO;
    }

    memcpy(kp->sk, seed, TG_ED25519_SK_LEN);
    return TG_OK;
}

tg_status_t tg_ed25519_keygen(tg_ed25519_keypair_t *kp)
{
    if (kp == NULL) {
        return TG_ERR_INVAL;
    }
    uint8_t seed[TG_ED25519_SK_LEN];
    if (RAND_bytes(seed, (int)sizeof(seed)) != 1) {
        return TG_ERR_IO;
    }
    const tg_status_t st = tg_ed25519_from_seed(seed, kp);
    tg_secure_zero(seed, sizeof(seed));
    return st;
}

tg_status_t tg_ed25519_sign(const uint8_t sk[TG_ED25519_SK_LEN], const void *msg, size_t len,
                            uint8_t sig[TG_ED25519_SIG_LEN])
{
    if (sk == NULL || sig == NULL || (msg == NULL && len != 0)) {
        return TG_ERR_INVAL;
    }
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, sk, TG_ED25519_SK_LEN);
    if (pkey == NULL) {
        return TG_ERR_IO;
    }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (ctx == NULL) {
        EVP_PKEY_free(pkey);
        return TG_ERR_NOMEM;
    }

    tg_status_t st = TG_ERR_IO;
    size_t sig_len = TG_ED25519_SIG_LEN;
    if (EVP_DigestSignInit(ctx, NULL, NULL, NULL, pkey) == 1 &&
        EVP_DigestSign(ctx, sig, &sig_len, (const unsigned char *)msg, len) == 1 &&
        sig_len == TG_ED25519_SIG_LEN) {
        st = TG_OK;
    }

    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return st;
}

bool tg_ed25519_verify(const uint8_t pk[TG_ED25519_PK_LEN], const void *msg, size_t len,
                       const uint8_t sig[TG_ED25519_SIG_LEN])
{
    if (pk == NULL || sig == NULL || (msg == NULL && len != 0)) {
        return false;
    }
    EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pk, TG_ED25519_PK_LEN);
    if (pkey == NULL) {
        return false;
    }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (ctx == NULL) {
        EVP_PKEY_free(pkey);
        return false;
    }

    const bool ok = (EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pkey) == 1 &&
                     EVP_DigestVerify(ctx, sig, TG_ED25519_SIG_LEN, (const unsigned char *)msg, len) == 1);

    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ok;
}

tg_status_t tg_aead_seal(const uint8_t key[TG_AEAD_KEY_LEN], const uint8_t nonce[TG_AEAD_NONCE_LEN],
                         const void *aad, size_t aad_len, const void *plain, size_t plain_len,
                         uint8_t *out, size_t out_size, size_t *out_len)
{
    if (key == NULL || nonce == NULL || out == NULL || out_len == NULL ||
        (plain == NULL && plain_len != 0) || (aad == NULL && aad_len != 0)) {
        return TG_ERR_INVAL;
    }
    if (plain_len > (size_t)INT_MAX || aad_len > (size_t)INT_MAX) {
        return TG_ERR_TOOBIG;
    }
    if (out_size < plain_len + TG_AEAD_TAG_LEN) {
        return TG_ERR_TOOBIG;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        return TG_ERR_NOMEM;
    }

    tg_status_t st = TG_ERR_IO;
    int len = 0;
    int total = 0;

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)TG_AEAD_NONCE_LEN, NULL) != 1 ||
        EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) != 1) {
        goto done;
    }
    if (aad_len > 0) {
        if (EVP_EncryptUpdate(ctx, NULL, &len, (const unsigned char *)aad, (int)aad_len) != 1) {
            goto done;
        }
    }
    if (plain_len > 0) {
        if (EVP_EncryptUpdate(ctx, out, &len, (const unsigned char *)plain, (int)plain_len) != 1) {
            goto done;
        }
        total = len;
    }
    if (EVP_EncryptFinal_ex(ctx, out + total, &len) != 1) {
        goto done;
    }
    total += len;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, (int)TG_AEAD_TAG_LEN,
                            out + (size_t)total) != 1) {
        goto done;
    }

    *out_len = (size_t)total + TG_AEAD_TAG_LEN;
    st = TG_OK;

done:
    EVP_CIPHER_CTX_free(ctx);
    return st;
}

tg_status_t tg_aead_open(const uint8_t key[TG_AEAD_KEY_LEN], const uint8_t nonce[TG_AEAD_NONCE_LEN],
                         const void *aad, size_t aad_len, const uint8_t *in, size_t in_len,
                         uint8_t *out, size_t out_size, size_t *out_len)
{
    if (key == NULL || nonce == NULL || in == NULL || out == NULL || out_len == NULL ||
        (aad == NULL && aad_len != 0)) {
        return TG_ERR_INVAL;
    }
    if (in_len < TG_AEAD_TAG_LEN) {
        return TG_ERR_FORMAT;
    }
    const size_t ct_len = in_len - TG_AEAD_TAG_LEN;
    if (ct_len > (size_t)INT_MAX || aad_len > (size_t)INT_MAX) {
        return TG_ERR_TOOBIG;
    }
    if (out_size < ct_len) {
        return TG_ERR_TOOBIG;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        return TG_ERR_NOMEM;
    }

    tg_status_t st = TG_ERR_SIG;
    int len = 0;
    int total = 0;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)TG_AEAD_NONCE_LEN, NULL) != 1 ||
        EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) != 1) {
        goto done;
    }
    if (aad_len > 0) {
        if (EVP_DecryptUpdate(ctx, NULL, &len, (const unsigned char *)aad, (int)aad_len) != 1) {
            goto done;
        }
    }
    if (ct_len > 0) {
        if (EVP_DecryptUpdate(ctx, out, &len, in, (int)ct_len) != 1) {
            goto done;
        }
        total = len;
    }

    uint8_t tag[TG_AEAD_TAG_LEN];
    memcpy(tag, in + ct_len, TG_AEAD_TAG_LEN);
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, (int)TG_AEAD_TAG_LEN, tag) != 1) {
        goto done;
    }
    if (EVP_DecryptFinal_ex(ctx, out + total, &len) != 1) {
        /* Подпись/тег не сошлись: out может содержать мусор, затираем. */
        tg_secure_zero(out, out_size);
        goto done;
    }
    total += len;

    *out_len = (size_t)total;
    st = TG_OK;

done:
    EVP_CIPHER_CTX_free(ctx);
    return st;
}

tg_status_t tg_aead_key_from_password(const char *password, const uint8_t salt[16],
                                      uint8_t key[TG_AEAD_KEY_LEN])
{
    if (password == NULL || salt == NULL || key == NULL) {
        return TG_ERR_INVAL;
    }
    const int rc = EVP_PBE_scrypt(password, strlen(password), salt, 16, TG_SCRYPT_N, TG_SCRYPT_R,
                                  TG_SCRYPT_P, TG_SCRYPT_MAXMEM, key, TG_AEAD_KEY_LEN);
    return (rc == 1) ? TG_OK : TG_ERR_IO;
}

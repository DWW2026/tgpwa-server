/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/push.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include "tgpwa/json.h"
#include "tgpwa/log.h"
#include "tgpwa/secure.h"
#include "tgpwa/util.h"

#define TG_PUSH_KEY_LEN 32u
#define TG_PUSH_PUB_LEN 65u
#define TG_PUSH_AUTH_LEN 16u
#define TG_PUSH_MAX_PLAIN 3000u
#define TG_PUSH_B64_MAX 512u

typedef struct {
    char endpoint[TG_PUSH_ENDPOINT_MAX];
    uint8_t p256dh[TG_PUSH_PUB_LEN];
    uint8_t auth[TG_PUSH_AUTH_LEN];
    bool used;
    uint64_t added_ms;
} push_sub_t;

typedef struct push_job {
    struct push_job *next;
    char payload[TG_PUSH_PAYLOAD_MAX];
} push_job_t;

struct tg_push {
    pthread_mutex_t lock;
    pthread_cond_t cond;
    pthread_t thread;
    bool thread_started;
    bool stop;
    push_job_t *head;
    push_job_t *tail;
    size_t queued;
    push_sub_t subs[TG_PUSH_MAX_SUBS];
    size_t sub_count;
    EVP_PKEY *vapid;
    uint8_t pub_raw[TG_PUSH_PUB_LEN];
    char pub_b64[128];
    char subject[256];
    bool enabled;
};

/* ------------------------------------------------------------------------- */
/* Base64url                                                                 */
/* ------------------------------------------------------------------------- */

static bool b64url_encode(const uint8_t *in, size_t len, char *out, size_t out_size)
{
    char tmp[TG_PUSH_B64_MAX * 2u];
    if (len > TG_PUSH_B64_MAX || tg_base64_encode(in, len, tmp, sizeof(tmp)) != TG_OK) {
        return false;
    }
    size_t o = 0;
    for (size_t i = 0; tmp[i] != '\0' && tmp[i] != '='; i++) {
        if (o + 1u >= out_size) {
            return false;
        }
        char c = tmp[i];
        if (c == '+') {
            c = '-';
        } else if (c == '/') {
            c = '_';
        }
        out[o++] = c;
    }
    out[o] = '\0';
    return true;
}

static bool b64url_decode(tg_str_t in, uint8_t *out, size_t out_size, size_t *out_len)
{
    char tmp[TG_PUSH_B64_MAX * 2u];
    if (in.len >= sizeof(tmp)) {
        return false;
    }
    size_t o = 0;
    for (size_t i = 0; i < in.len; i++) {
        char c = (char)in.data[i];
        if (c == '-') {
            c = '+';
        } else if (c == '_') {
            c = '/';
        }
        tmp[o++] = c;
    }
    while ((o % 4u) != 0u) {
        if (o + 1u >= sizeof(tmp)) {
            return false;
        }
        tmp[o++] = '=';
    }
    tmp[o] = '\0';
    return tg_base64_decode(tg_str(tmp), out, out_size, out_len) == TG_OK;
}

/* ------------------------------------------------------------------------- */
/* VAPID-ключ                                                                */
/* ------------------------------------------------------------------------- */

static EVP_PKEY *ec_keygen(void)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (ctx == NULL) {
        return NULL;
    }
    EVP_PKEY *key = NULL;
    if (EVP_PKEY_keygen_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1) <= 0 ||
        EVP_PKEY_keygen(ctx, &key) <= 0) {
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static EVP_PKEY *load_vapid_key(const char *path)
{
    if (path == NULL || path[0] == '\0') {
        return ec_keygen();
    }
    const int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        TG_LOG_ERROR("push: не открыть VAPID-ключ %s: %s", path, strerror(errno));
        return NULL;
    }
    uint8_t seed[TG_PUSH_KEY_LEN + 8u];
    ssize_t n;
    do {
        n = read(fd, seed, sizeof(seed));
    } while (n < 0 && errno == EINTR);
    (void)close(fd);
    if (n < (ssize_t)TG_PUSH_KEY_LEN) {
        TG_LOG_ERROR("push: VAPID-ключ %s короче 32 байт", path);
        tg_secure_zero(seed, sizeof(seed));
        return NULL;
    }
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key(EVP_PKEY_EC, NULL, seed, TG_PUSH_KEY_LEN);
    tg_secure_zero(seed, sizeof(seed));
    if (key == NULL) {
        TG_LOG_ERROR("push: VAPID-ключ %s не является ключом P-256", path);
    }
    return key;
}

static bool export_pub(EVP_PKEY *key, uint8_t out[TG_PUSH_PUB_LEN])
{
    size_t len = TG_PUSH_PUB_LEN;
    if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, out, TG_PUSH_PUB_LEN,
                                        &len) != 1 ||
        len != TG_PUSH_PUB_LEN || out[0] != 0x04) {
        return false;
    }
    return true;
}

static EVP_PKEY *import_pub(const uint8_t pub[TG_PUSH_PUB_LEN])
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (ctx == NULL) {
        return NULL;
    }
    EVP_PKEY *key = NULL;
    OSSL_PARAM params[3];
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                                 (char *)"prime256v1", 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)pub,
                                                  TG_PUSH_PUB_LEN);
    params[2] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_fromdata_init(ctx) != 1 ||
        EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, params) != 1) {
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

bool tg_push_enabled(const tg_push_t *push)
{
    return push != NULL && push->enabled;
}

const char *tg_push_public_key(const tg_push_t *push)
{
    return (push != NULL && push->enabled) ? push->pub_b64 : NULL;
}

size_t tg_push_public_key_raw(const tg_push_t *push, uint8_t out[TG_PUSH_PUB_LEN])
{
    if (push == NULL || !push->enabled || out == NULL) {
        return 0;
    }
    memcpy(out, push->pub_raw, TG_PUSH_PUB_LEN);
    return TG_PUSH_PUB_LEN;
}

/* ------------------------------------------------------------------------- */
/* HKDF и шифрование aes128gcm                                               */
/* ------------------------------------------------------------------------- */

static void hkdf_extract(const uint8_t *salt, size_t salt_len, const uint8_t *ikm,
                         size_t ikm_len, uint8_t out[32])
{
    (void)tg_hmac_sha256(salt, salt_len, ikm, ikm_len, out);
}

static bool hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t info_len,
                        uint8_t *out, size_t out_len)
{
    uint8_t t[32];
    size_t t_len = 0;
    size_t done = 0;
    uint8_t counter = 1;
    uint8_t buf[32u + 256u + 1u];
    if (info_len > 256u) {
        return false;
    }
    while (done < out_len) {
        const size_t n = t_len + info_len + 1u;
        memcpy(buf, t, t_len);
        memcpy(buf + t_len, info, info_len);
        buf[t_len + info_len] = counter;
        if (tg_hmac_sha256(prk, 32, buf, n, t) != TG_OK) {
            tg_secure_zero(t, sizeof(t));
            return false;
        }
        const size_t take = TG_MIN(sizeof(t), out_len - done);
        memcpy(out + done, t, take);
        done += take;
        t_len = sizeof(t);
        counter++;
    }
    tg_secure_zero(t, sizeof(t));
    tg_secure_zero(buf, sizeof(buf));
    return true;
}

static bool aes128gcm_encrypt(const uint8_t key[16], const uint8_t nonce[12],
                              const uint8_t *plain, size_t plain_len, uint8_t *out,
                              size_t out_size, size_t *out_len)
{
    if (out_size < plain_len + 16u) {
        return false;
    }
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL) {
        return false;
    }
    int n = 0;
    int n2 = 0;
    bool ok = false;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
        EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) == 1 &&
        EVP_EncryptUpdate(ctx, out, &n, plain, (int)plain_len) == 1 &&
        EVP_EncryptFinal_ex(ctx, out + n, &n2) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, out + n + n2) == 1) {
        *out_len = (size_t)n + (size_t)n2 + 16u;
        ok = true;
    }
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

tg_status_t tg_push_encrypt(const uint8_t ua_pub[TG_PUSH_PUB_LEN],
                            const uint8_t auth[TG_PUSH_AUTH_LEN], const uint8_t *payload,
                            size_t len, uint8_t *out, size_t out_size, size_t *out_len)
{
    if (ua_pub == NULL || auth == NULL || payload == NULL || out == NULL || out_len == NULL) {
        return TG_ERR_INVAL;
    }
    if (len > TG_PUSH_MAX_PLAIN ||
        out_size < 16u + 4u + 1u + TG_PUSH_PUB_LEN + len + 1u + 16u) {
        return TG_ERR_TOOBIG;
    }

    EVP_PKEY *eph = ec_keygen();
    if (eph == NULL) {
        return TG_ERR_NOMEM;
    }
    uint8_t as_pub[TG_PUSH_PUB_LEN];
    if (!export_pub(eph, as_pub)) {
        EVP_PKEY_free(eph);
        return TG_ERR_STATE;
    }
    EVP_PKEY *peer = import_pub(ua_pub);
    if (peer == NULL) {
        EVP_PKEY_free(eph);
        return TG_ERR_INVAL;
    }

    uint8_t shared[32];
    size_t shared_len = sizeof(shared);
    EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new(eph, NULL);
    tg_status_t st = TG_ERR_STATE;
    if (dctx != NULL && EVP_PKEY_derive_init(dctx) == 1 &&
        EVP_PKEY_derive_set_peer(dctx, peer) == 1 &&
        EVP_PKEY_derive(dctx, shared, &shared_len) == 1 && shared_len == sizeof(shared)) {
        st = TG_OK;
    }
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(peer);
    EVP_PKEY_free(eph);
    if (st != TG_OK) {
        tg_secure_zero(shared, sizeof(shared));
        return st;
    }

    uint8_t prk_key[32];
    hkdf_extract(auth, TG_PUSH_AUTH_LEN, shared, sizeof(shared), prk_key);
    tg_secure_zero(shared, sizeof(shared));

    uint8_t key_info[13u + 1u + TG_PUSH_PUB_LEN + TG_PUSH_PUB_LEN];
    memcpy(key_info, "WebPush: info", 13u);
    key_info[13] = 0;
    memcpy(key_info + 14u, ua_pub, TG_PUSH_PUB_LEN);
    memcpy(key_info + 14u + TG_PUSH_PUB_LEN, as_pub, TG_PUSH_PUB_LEN);

    uint8_t ikm[32];
    if (!hkdf_expand(prk_key, key_info, sizeof(key_info), ikm, sizeof(ikm))) {
        tg_secure_zero(prk_key, sizeof(prk_key));
        return TG_ERR_STATE;
    }
    tg_secure_zero(prk_key, sizeof(prk_key));

    uint8_t salt[16];
    if (tg_random_bytes(salt, sizeof(salt)) != TG_OK) {
        tg_secure_zero(ikm, sizeof(ikm));
        return TG_ERR_STATE;
    }
    uint8_t prk[32];
    hkdf_extract(salt, sizeof(salt), ikm, sizeof(ikm), prk);
    tg_secure_zero(ikm, sizeof(ikm));

    static const uint8_t cek_info[] = "Content-Encoding: aes128gcm";
    static const uint8_t nonce_info[] = "Content-Encoding: nonce";
    uint8_t cek[16];
    uint8_t nonce[12];
    const bool ok = hkdf_expand(prk, cek_info, sizeof(cek_info), cek, sizeof(cek)) &&
                    hkdf_expand(prk, nonce_info, sizeof(nonce_info), nonce, sizeof(nonce));
    tg_secure_zero(prk, sizeof(prk));
    if (!ok) {
        return TG_ERR_STATE;
    }

    uint8_t *plain = malloc(len + 1u);
    if (plain == NULL) {
        tg_secure_zero(cek, sizeof(cek));
        tg_secure_zero(nonce, sizeof(nonce));
        return TG_ERR_NOMEM;
    }
    memcpy(plain, payload, len);
    plain[len] = 0x02; /* последняя запись без padding */

    memcpy(out, salt, sizeof(salt));
    out[16] = 0;
    out[17] = 0;
    out[18] = 0x10;
    out[19] = 0x00; /* rs = 4096 */
    out[20] = TG_PUSH_PUB_LEN;
    memcpy(out + 21, as_pub, TG_PUSH_PUB_LEN);

    size_t cipher_len = 0;
    const bool enc = aes128gcm_encrypt(cek, nonce, plain, len + 1u, out + 86,
                                       out_size - 86u, &cipher_len);
    tg_secure_zero(plain, len + 1u);
    free(plain);
    tg_secure_zero(cek, sizeof(cek));
    tg_secure_zero(nonce, sizeof(nonce));
    if (!enc) {
        return TG_ERR_STATE;
    }
    *out_len = 86u + cipher_len;
    return TG_OK;
}

/* ------------------------------------------------------------------------- */
/* VAPID JWT                                                                 */
/* ------------------------------------------------------------------------- */

tg_status_t tg_push_vapid_jwt(const tg_push_t *push, const char *audience, int64_t now,
                              char *out, size_t out_size)
{
    if (push == NULL || !push->enabled || audience == NULL || out == NULL) {
        return TG_ERR_INVAL;
    }
    static const char header[] = "{\"typ\":\"JWT\",\"alg\":\"ES256\"}";
    char h64[128];
    if (!b64url_encode((const uint8_t *)header, sizeof(header) - 1u, h64, sizeof(h64))) {
        return TG_ERR_STATE;
    }

    char aud_esc[512];
    char sub_esc[512];
    if (tg_json_escape(audience, strlen(audience), aud_esc, sizeof(aud_esc)) != TG_OK ||
        tg_json_escape(push->subject, strlen(push->subject), sub_esc, sizeof(sub_esc)) != TG_OK) {
        return TG_ERR_INVAL;
    }
    char payload[1024];
    const int pn = snprintf(payload, sizeof(payload), "{\"aud\":%s,\"exp\":%lld,\"sub\":%s}",
                            aud_esc, (long long)(now + 12 * 3600), sub_esc);
    if (pn < 0 || (size_t)pn >= sizeof(payload)) {
        return TG_ERR_TOOBIG;
    }
    char p64[1400];
    if (!b64url_encode((const uint8_t *)payload, (size_t)pn, p64, sizeof(p64))) {
        return TG_ERR_STATE;
    }

    char input[1600];
    const int in_len = snprintf(input, sizeof(input), "%s.%s", h64, p64);
    if (in_len < 0 || (size_t)in_len >= sizeof(input)) {
        return TG_ERR_TOOBIG;
    }

    EVP_MD_CTX *md = EVP_MD_CTX_new();
    if (md == NULL) {
        return TG_ERR_NOMEM;
    }
    uint8_t der[128];
    size_t der_len = sizeof(der);
    tg_status_t st = TG_ERR_STATE;
    if (EVP_DigestSignInit(md, NULL, EVP_sha256(), NULL, push->vapid) == 1 &&
        EVP_DigestSignUpdate(md, input, (size_t)in_len) == 1 &&
        EVP_DigestSignFinal(md, der, &der_len) == 1) {
        const uint8_t *p = der;
        ECDSA_SIG *sig = d2i_ECDSA_SIG(NULL, &p, (long)der_len);
        if (sig != NULL) {
            const BIGNUM *r = NULL;
            const BIGNUM *s = NULL;
            ECDSA_SIG_get0(sig, &r, &s);
            uint8_t raw[64];
            if (BN_bn2binpad(r, raw, 32) == 32 && BN_bn2binpad(s, raw + 32, 32) == 32) {
                char s64[128];
                if (b64url_encode(raw, sizeof(raw), s64, sizeof(s64))) {
                    const int on = snprintf(out, out_size, "%s.%s", input, s64);
                    if (on > 0 && (size_t)on < out_size) {
                        st = TG_OK;
                    }
                }
            }
            ECDSA_SIG_free(sig);
        }
    }
    EVP_MD_CTX_free(md);
    return st;
}

/* ------------------------------------------------------------------------- */
/* Подписки                                                                  */
/* ------------------------------------------------------------------------- */

static push_sub_t *find_sub(tg_push_t *push, const char *endpoint)
{
    for (size_t i = 0; i < TG_PUSH_MAX_SUBS; i++) {
        if (push->subs[i].used && strcmp(push->subs[i].endpoint, endpoint) == 0) {
            return &push->subs[i];
        }
    }
    return NULL;
}

tg_status_t tg_push_add_subscription(tg_push_t *push, const char *json, size_t len)
{
    if (push == NULL || !push->enabled || json == NULL || len == 0) {
        return TG_ERR_INVAL;
    }
    tg_json_doc_t doc;
    tg_json_value_t *root = NULL;
    if (tg_json_parse(&doc, json, len, &root) != TG_OK || root == NULL) {
        return TG_ERR_FORMAT;
    }
    tg_str_t endpoint_raw;
    if (!tg_json_string(tg_json_get(root, "endpoint"), &endpoint_raw)) {
        return TG_ERR_FORMAT;
    }
    char endpoint[TG_PUSH_ENDPOINT_MAX];
    if (tg_json_decode_string(endpoint_raw, endpoint, sizeof(endpoint), NULL) != TG_OK ||
        strncmp(endpoint, "https://", 8u) != 0) {
        return TG_ERR_INVAL;
    }
    const tg_json_value_t *keys = tg_json_get(root, "keys");
    tg_str_t p256dh_raw;
    tg_str_t auth_raw;
    if (!tg_json_string(tg_json_get(keys, "p256dh"), &p256dh_raw) ||
        !tg_json_string(tg_json_get(keys, "auth"), &auth_raw)) {
        return TG_ERR_FORMAT;
    }
    uint8_t p256dh[TG_PUSH_PUB_LEN];
    uint8_t auth[TG_PUSH_AUTH_LEN];
    size_t p256dh_len = 0;
    size_t auth_len = 0;
    if (!b64url_decode(p256dh_raw, p256dh, sizeof(p256dh), &p256dh_len) ||
        !b64url_decode(auth_raw, auth, sizeof(auth), &auth_len) ||
        p256dh_len != TG_PUSH_PUB_LEN || p256dh[0] != 0x04 || auth_len != TG_PUSH_AUTH_LEN) {
        return TG_ERR_INVAL;
    }

    pthread_mutex_lock(&push->lock);
    push_sub_t *sub = find_sub(push, endpoint);
    if (sub == NULL) {
        for (size_t i = 0; i < TG_PUSH_MAX_SUBS; i++) {
            if (!push->subs[i].used) {
                sub = &push->subs[i];
                break;
            }
        }
    }
    if (sub == NULL) {
        /* Вытесняем самую старую подписку. */
        sub = &push->subs[0];
        for (size_t i = 1; i < TG_PUSH_MAX_SUBS; i++) {
            if (push->subs[i].added_ms < sub->added_ms) {
                sub = &push->subs[i];
            }
        }
        push->sub_count--;
    }
    if (!sub->used) {
        sub->used = true;
        push->sub_count++;
    }
    (void)tg_strlcpy(sub->endpoint, endpoint, sizeof(sub->endpoint));
    memcpy(sub->p256dh, p256dh, sizeof(p256dh));
    memcpy(sub->auth, auth, sizeof(auth));
    sub->added_ms = tg_now_mono_ms();
    pthread_mutex_unlock(&push->lock);
    return TG_OK;
}

tg_status_t tg_push_remove_subscription(tg_push_t *push, const char *endpoint)
{
    if (push == NULL || endpoint == NULL) {
        return TG_ERR_INVAL;
    }
    pthread_mutex_lock(&push->lock);
    push_sub_t *sub = find_sub(push, endpoint);
    if (sub != NULL) {
        tg_secure_zero(sub, sizeof(*sub));
        if (push->sub_count > 0) {
            push->sub_count--;
        }
    }
    pthread_mutex_unlock(&push->lock);
    return sub != NULL ? TG_OK : TG_ERR_NOTFOUND;
}

/* ------------------------------------------------------------------------- */
/* HTTPS-отправка                                                            */
/* ------------------------------------------------------------------------- */

static bool parse_endpoint(const char *url, char *host, size_t host_size, char *path,
                           size_t path_size)
{
    if (url == NULL || strncmp(url, "https://", 8u) != 0) {
        return false;
    }
    const char *p = url + 8;
    const char *slash = strchr(p, '/');
    const char *host_end = (slash != NULL) ? slash : p + strlen(p);
    if (host_end == p || (size_t)(host_end - p) >= host_size) {
        return false;
    }
    /* Push-сервисы — DNS-имена на 443. IP-литералы и нестандартные порты
     * запрещены, чтобы подписка не превратила сервер в SSRF-прокси. */
    for (const char *c = p; c < host_end; c++) {
        const char ch = *c;
        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '.' || ch == '-')) {
            return false;
        }
    }
    memcpy(host, p, (size_t)(host_end - p));
    host[host_end - p] = '\0';
    const char *slash2 = strchr(host, '/');
    if (slash2 != NULL) {
        return false;
    }
    const char *use_path = (slash != NULL) ? slash : "/";
    if (strlen(use_path) >= path_size) {
        return false;
    }
    (void)tg_strlcpy(path, use_path, path_size);
    return true;
}

static int https_post(const char *endpoint, const char *jwt, const char *pub_b64,
                      const uint8_t *body, size_t body_len)
{
    char host[256];
    char path[512];
    if (!parse_endpoint(endpoint, host, sizeof(host), path, sizeof(path))) {
        return -1;
    }
    char request[2048];
    const int rn = snprintf(request, sizeof(request),
                            "POST %s HTTP/1.1\r\n"
                            "Host: %s\r\n"
                            "TTL: 600\r\n"
                            "Urgency: normal\r\n"
                            "Content-Encoding: aes128gcm\r\n"
                            "Content-Type: application/octet-stream\r\n"
                            "Authorization: vapid t=%s, k=%s\r\n"
                            "Content-Length: %zu\r\n"
                            "Connection: close\r\n\r\n",
                            path, host, jwt, pub_b64, body_len);
    if (rn < 0 || (size_t)rn >= sizeof(request)) {
        return -1;
    }

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) {
        return -1;
    }
    (void)SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    (void)SSL_CTX_set_default_verify_paths(ctx);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    BIO *bio = BIO_new_ssl_connect(ctx);
    if (bio == NULL) {
        SSL_CTX_free(ctx);
        return -1;
    }
    SSL *ssl = NULL;
    BIO_get_ssl(bio, &ssl);
    if (ssl == NULL) {
        BIO_free_all(bio);
        SSL_CTX_free(ctx);
        return -1;
    }
    (void)SSL_set_tlsext_host_name(ssl, host);
    (void)SSL_set1_host(ssl, host);
    (void)BIO_set_conn_hostname(bio, host);
    (void)BIO_set_conn_port(bio, "443");

    int status = -1;
    if (BIO_do_connect(bio) > 0 && SSL_get_verify_result(ssl) == X509_V_OK) {
        size_t off = 0;
        bool write_ok = true;
        while (off < (size_t)rn) {
            const int n = BIO_write(bio, request + off, rn - (int)off);
            if (n <= 0) {
                write_ok = false;
                break;
            }
            off += (size_t)n;
        }
        off = 0;
        while (write_ok && off < body_len) {
            const int n = BIO_write(bio, body + off, (int)(body_len - off));
            if (n <= 0) {
                write_ok = false;
                break;
            }
            off += (size_t)n;
        }
        if (write_ok) {
            char line[128];
            if (BIO_gets(bio, line, sizeof(line)) > 0 &&
                strncmp(line, "HTTP/1.", 7u) == 0 && strlen(line) >= 12u) {
                status = (line[9] - '0') * 100 + (line[10] - '0') * 10 + (line[11] - '0');
            }
        }
    }
    BIO_free_all(bio);
    SSL_CTX_free(ctx);
    return status;
}

static void send_one(tg_push_t *push, const push_sub_t *sub, const char *payload)
{
    char host[256];
    char path[512];
    if (!parse_endpoint(sub->endpoint, host, sizeof(host), path, sizeof(path))) {
        return;
    }
    char audience[300];
    const int an = snprintf(audience, sizeof(audience), "https://%s", host);
    if (an < 0 || (size_t)an >= sizeof(audience)) {
        return;
    }
    char jwt[2048];
    if (tg_push_vapid_jwt(push, audience, (int64_t)time(NULL), jwt, sizeof(jwt)) != TG_OK) {
        return;
    }
    uint8_t body[4096];
    size_t body_len = 0;
    if (tg_push_encrypt(sub->p256dh, sub->auth, (const uint8_t *)payload, strlen(payload), body,
                        sizeof(body), &body_len) != TG_OK) {
        return;
    }
    const int status = https_post(sub->endpoint, jwt, push->pub_b64, body, body_len);
    if (status == 404 || status == 410) {
        (void)tg_push_remove_subscription(push, sub->endpoint);
    } else if (status < 200 || status >= 300) {
        TG_LOG_DEBUG("push: endpoint ответил %d", status);
    }
}

static void *push_worker(void *arg)
{
    tg_push_t *push = arg;
    for (;;) {
        pthread_mutex_lock(&push->lock);
        while (push->head == NULL && !push->stop) {
            pthread_cond_wait(&push->cond, &push->lock);
        }
        if (push->stop && push->head == NULL) {
            pthread_mutex_unlock(&push->lock);
            break;
        }
        push_job_t *job = push->head;
        push->head = job->next;
        if (push->head == NULL) {
            push->tail = NULL;
        }
        if (push->queued > 0) {
            push->queued--;
        }
        const size_t count = push->sub_count;
        push_sub_t *snapshot = count > 0 ? malloc(count * sizeof(*snapshot)) : NULL;
        if (snapshot != NULL) {
            size_t at = 0;
            for (size_t i = 0; i < TG_PUSH_MAX_SUBS && at < count; i++) {
                if (push->subs[i].used) {
                    snapshot[at++] = push->subs[i];
                }
            }
        } else if (count > 0) {
            /* Без снимка рассылка невозможна: уведомление теряется, но воркер жив. */
            TG_LOG_WARN("push: не выделить снимок из %zu подписок, уведомление пропущено", count);
        }
        pthread_mutex_unlock(&push->lock);

        if (snapshot != NULL) {
            for (size_t i = 0; i < count; i++) {
                send_one(push, &snapshot[i], job->payload);
            }
            tg_secure_zero(snapshot, count * sizeof(*snapshot));
            free(snapshot);
        }
        tg_secure_zero(job->payload, sizeof(job->payload));
        free(job);
    }
    return NULL;
}

static void enqueue(tg_push_t *push, const char *payload)
{
    if (push == NULL || !push->enabled) {
        return;
    }
    pthread_mutex_lock(&push->lock);
    if (push->sub_count == 0 || push->queued >= TG_PUSH_QUEUE_MAX) {
        pthread_mutex_unlock(&push->lock);
        return;
    }
    push_job_t *job = calloc(1, sizeof(*job));
    if (job == NULL) {
        pthread_mutex_unlock(&push->lock);
        return;
    }
    (void)tg_strlcpy(job->payload, payload, sizeof(job->payload));
    if (push->tail != NULL) {
        push->tail->next = job;
    } else {
        push->head = job;
    }
    push->tail = job;
    push->queued++;
    pthread_cond_signal(&push->cond);
    pthread_mutex_unlock(&push->lock);
}

/* ------------------------------------------------------------------------- */
/* Входящие сообщения                                                        */
/* ------------------------------------------------------------------------- */

void tg_push_on_message(tg_push_t *push, const char *json, size_t len)
{
    if (push == NULL || !push->enabled || json == NULL || len == 0) {
        return;
    }
    if (memmem(json, len, "\"updateNewMessage\"", 18u) == NULL) {
        return;
    }
    tg_json_doc_t doc;
    tg_json_value_t *root = NULL;
    if (tg_json_parse(&doc, json, len, &root) != TG_OK || root == NULL) {
        return;
    }
    const tg_json_value_t *message = tg_json_get(root, "message");
    if (message == NULL) {
        return;
    }
    bool outgoing = false;
    if (tg_json_bool_value(tg_json_get(message, "is_outgoing"), &outgoing) && outgoing) {
        return;
    }
    uint64_t chat_id = 0;
    uint64_t message_id = 0;
    (void)tg_json_u64(tg_json_get(message, "chat_id"), &chat_id);
    (void)tg_json_u64(tg_json_get(message, "id"), &message_id);

    const tg_json_value_t *content = tg_json_get(message, "content");
    tg_str_t type;
    if (!tg_json_string(tg_json_get(content, "@type"), &type) ||
        !tg_str_eq_cstr(type, "messageText")) {
        return;
    }
    tg_str_t raw;
    if (!tg_json_string(tg_json_get(tg_json_get(content, "text"), "text"), &raw)) {
        return;
    }
    char text[512];
    if (tg_json_decode_string(raw, text, sizeof(text), NULL) != TG_OK) {
        return;
    }
    if (strlen(text) > 300u) {
        text[300] = '\0';
    }
    char escaped[2048];
    if (tg_json_escape(text, strlen(text), escaped, sizeof(escaped)) != TG_OK) {
        return;
    }
    char payload[TG_PUSH_PAYLOAD_MAX];
    const int n = snprintf(payload, sizeof(payload),
                           "{\"title\":\"TGPWA\",\"body\":%s,\"chat_id\":%llu,"
                           "\"message_id\":%llu}",
                           escaped, (unsigned long long)chat_id,
                           (unsigned long long)message_id);
    if (n < 0 || (size_t)n >= sizeof(payload)) {
        return;
    }
    enqueue(push, payload);
}

/* ------------------------------------------------------------------------- */
/* Жизненный цикл                                                            */
/* ------------------------------------------------------------------------- */

tg_push_t *tg_push_create(const char *vapid_key_path, const char *subject)
{
    tg_push_t *push = calloc(1, sizeof(*push));
    if (push == NULL) {
        return NULL;
    }
    pthread_mutex_init(&push->lock, NULL);
    pthread_cond_init(&push->cond, NULL);
    (void)tg_strlcpy(push->subject,
                     (subject != NULL && subject[0] != '\0') ? subject
                                                              : "mailto:admin@localhost",
                     sizeof(push->subject));
    push->vapid = load_vapid_key(vapid_key_path);
    if (push->vapid == NULL) {
        pthread_cond_destroy(&push->cond);
        pthread_mutex_destroy(&push->lock);
        free(push);
        return NULL;
    }
    if (!export_pub(push->vapid, push->pub_raw) ||
        !b64url_encode(push->pub_raw, sizeof(push->pub_raw), push->pub_b64,
                       sizeof(push->pub_b64))) {
        EVP_PKEY_free(push->vapid);
        pthread_cond_destroy(&push->cond);
        pthread_mutex_destroy(&push->lock);
        free(push);
        return NULL;
    }
    push->enabled = true;
    if (vapid_key_path == NULL || vapid_key_path[0] == '\0') {
        TG_LOG_WARN("push: VAPID-ключ не задан, используется временный (подписки не переживут "
                    "рестарт)");
    }
    if (pthread_create(&push->thread, NULL, push_worker, push) != 0) {
        EVP_PKEY_free(push->vapid);
        pthread_cond_destroy(&push->cond);
        pthread_mutex_destroy(&push->lock);
        free(push);
        return NULL;
    }
    push->thread_started = true;
    return push;
}

void tg_push_destroy(tg_push_t *push)
{
    if (push == NULL) {
        return;
    }
    if (push->thread_started) {
        pthread_mutex_lock(&push->lock);
        push->stop = true;
        pthread_cond_signal(&push->cond);
        pthread_mutex_unlock(&push->lock);
        pthread_join(push->thread, NULL);
    }
    push_job_t *job = push->head;
    while (job != NULL) {
        push_job_t *next = job->next;
        tg_secure_zero(job->payload, sizeof(job->payload));
        free(job);
        job = next;
    }
    tg_secure_zero(push->subs, sizeof(push->subs));
    if (push->vapid != NULL) {
        EVP_PKEY_free(push->vapid);
    }
    pthread_cond_destroy(&push->cond);
    pthread_mutex_destroy(&push->lock);
    free(push);
}

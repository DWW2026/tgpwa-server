/* SPDX-License-Identifier: AGPL-3.0-only */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include "tgpwa/httpd.h"
#include "tgpwa/push.h"
#include "tgpwa/util.h"
#include "tgpwa/vfs.h"

static int g_failures;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            g_failures++;                                                                          \
        }                                                                                          \
    } while (0)

static bool b64url_decode(tg_str_t in, uint8_t *out, size_t out_size, size_t *out_len)
{
    char tmp[512];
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
        tmp[o++] = '=';
    }
    tmp[o] = '\0';
    return tg_base64_decode(tg_str(tmp), out, out_size, out_len) == TG_OK;
}

static void hkdf_extract(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                         uint8_t out[32])
{
    (void)tg_hmac_sha256(salt, salt_len, ikm, ikm_len, out);
}

static bool hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t info_len, uint8_t *out,
                        size_t out_len)
{
    uint8_t t[32];
    size_t t_len = 0;
    size_t done = 0;
    uint8_t counter = 1;
    uint8_t buf[32u + 256u + 1u];
    while (done < out_len) {
        const size_t n = t_len + info_len + 1u;
        memcpy(buf, t, t_len);
        memcpy(buf + t_len, info, info_len);
        buf[t_len + info_len] = counter;
        if (tg_hmac_sha256(prk, 32, buf, n, t) != TG_OK) {
            return false;
        }
        const size_t take = TG_MIN(sizeof(t), out_len - done);
        memcpy(out + done, t, take);
        done += take;
        t_len = sizeof(t);
        counter++;
    }
    return true;
}

static EVP_PKEY *import_pub(const uint8_t pub[65])
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (ctx == NULL) {
        return NULL;
    }
    EVP_PKEY *key = NULL;
    OSSL_PARAM params[3];
    params[0] =
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char *)"prime256v1", 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)pub, 65);
    params[2] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_fromdata_init(ctx) != 1 ||
        EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, params) != 1) {
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static EVP_PKEY *ua_keygen(uint8_t pub[65])
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    CHECK(ctx != NULL);
    EVP_PKEY *key = NULL;
    CHECK(EVP_PKEY_keygen_init(ctx) > 0);
    CHECK(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1) > 0);
    CHECK(EVP_PKEY_keygen(ctx, &key) > 0);
    EVP_PKEY_CTX_free(ctx);
    if (key != NULL) {
        size_t len = 65;
        CHECK(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, pub, 65, &len) == 1);
        CHECK(len == 65);
    }
    return key;
}

static void test_vapid_jwt(tg_push_t *push)
{
    uint8_t pub[65];
    CHECK(tg_push_public_key_raw(push, pub) == 65);
    CHECK(tg_push_public_key(push) != NULL);

    char jwt[2048];
    CHECK(tg_push_vapid_jwt(push, "https://push.example.com", 1700000000, jwt, sizeof(jwt)) ==
          TG_OK);

    char *dot1 = strchr(jwt, '.');
    CHECK(dot1 != NULL);
    char *dot2 = dot1 != NULL ? strchr(dot1 + 1, '.') : NULL;
    CHECK(dot2 != NULL);
    if (dot1 == NULL || dot2 == NULL) {
        return;
    }
    *dot2 = '\0';
    const size_t input_len = (size_t)(dot2 - jwt);
    const tg_str_t sig_part = tg_str(dot2 + 1);
    uint8_t sig[64];
    size_t sig_len = 0;
    CHECK(b64url_decode(sig_part, sig, sizeof(sig), &sig_len));
    CHECK(sig_len == 64);

    EVP_PKEY *peer = import_pub(pub);
    CHECK(peer != NULL);
    if (peer == NULL) {
        return;
    }
    ECDSA_SIG *esig = ECDSA_SIG_new();
    CHECK(esig != NULL);
    BIGNUM *r = BN_bin2bn(sig, 32, NULL);
    BIGNUM *s = BN_bin2bn(sig + 32, 32, NULL);
    CHECK(r != NULL && s != NULL);
    CHECK(ECDSA_SIG_set0(esig, r, s) == 1);

    uint8_t *der = NULL;
    const int der_len = i2d_ECDSA_SIG(esig, &der);
    CHECK(der_len > 0);
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    CHECK(md != NULL);
    CHECK(EVP_DigestVerifyInit(md, NULL, EVP_sha256(), NULL, peer) == 1);
    CHECK(EVP_DigestVerifyUpdate(md, jwt, input_len) == 1);
    CHECK(EVP_DigestVerifyFinal(md, der, (size_t)der_len) == 1);
    EVP_MD_CTX_free(md);
    OPENSSL_free(der);
    ECDSA_SIG_free(esig);
    EVP_PKEY_free(peer);
}

static void test_encrypt_roundtrip(void)
{
    uint8_t ua_pub[65];
    EVP_PKEY *ua = ua_keygen(ua_pub);
    CHECK(ua != NULL);
    if (ua == NULL) {
        return;
    }
    uint8_t auth[16];
    for (size_t i = 0; i < sizeof(auth); i++) {
        auth[i] = (uint8_t)(i + 1u);
    }
    const char payload[] = "hello web push";
    uint8_t body[4096];
    size_t body_len = 0;
    CHECK(tg_push_encrypt(ua_pub, auth, (const uint8_t *)payload, strlen(payload), body,
                          sizeof(body), &body_len) == TG_OK);
    CHECK(body_len == 86u + strlen(payload) + 1u + 16u);
    CHECK(body[20] == 65);
    const uint8_t *as_pub = body + 21;
    CHECK(as_pub[0] == 0x04);

    EVP_PKEY *peer = import_pub(as_pub);
    CHECK(peer != NULL);
    if (peer == NULL) {
        EVP_PKEY_free(ua);
        return;
    }
    uint8_t shared[32];
    size_t shared_len = sizeof(shared);
    EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new(ua, NULL);
    CHECK(dctx != NULL);
    CHECK(EVP_PKEY_derive_init(dctx) == 1);
    CHECK(EVP_PKEY_derive_set_peer(dctx, peer) == 1);
    CHECK(EVP_PKEY_derive(dctx, shared, &shared_len) == 1);
    CHECK(shared_len == 32);
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(peer);

    uint8_t prk_key[32];
    hkdf_extract(auth, sizeof(auth), shared, sizeof(shared), prk_key);
    uint8_t key_info[13u + 1u + 65u + 65u];
    memcpy(key_info, "WebPush: info", 13u);
    key_info[13] = 0;
    memcpy(key_info + 14u, ua_pub, 65);
    memcpy(key_info + 14u + 65u, as_pub, 65);
    uint8_t ikm[32];
    CHECK(hkdf_expand(prk_key, key_info, sizeof(key_info), ikm, sizeof(ikm)));
    uint8_t prk[32];
    hkdf_extract(body, 16, ikm, sizeof(ikm), prk);
    static const uint8_t cek_info[] = "Content-Encoding: aes128gcm";
    static const uint8_t nonce_info[] = "Content-Encoding: nonce";
    uint8_t cek[16];
    uint8_t nonce[12];
    CHECK(hkdf_expand(prk, cek_info, sizeof(cek_info), cek, sizeof(cek)));
    CHECK(hkdf_expand(prk, nonce_info, sizeof(nonce_info), nonce, sizeof(nonce)));

    const size_t cipher_len = body_len - 86u;
    CHECK(cipher_len > 16u);
    const size_t plain_len = cipher_len - 16u;
    uint8_t plain[256];
    CHECK(plain_len <= sizeof(plain));
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    CHECK(ctx != NULL);
    int n = 0;
    int n2 = 0;
    CHECK(EVP_DecryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, NULL, NULL) == 1);
    CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1);
    CHECK(EVP_DecryptInit_ex(ctx, NULL, NULL, cek, nonce) == 1);
    CHECK(EVP_DecryptUpdate(ctx, plain, &n, body + 86, (int)plain_len) == 1);
    uint8_t tag[16];
    memcpy(tag, body + 86 + plain_len, sizeof(tag));
    CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag) == 1);
    CHECK(EVP_DecryptFinal_ex(ctx, plain + n, &n2) == 1);
    EVP_CIPHER_CTX_free(ctx);
    CHECK((size_t)(n + n2) == strlen(payload) + 1u);
    CHECK(memcmp(plain, payload, strlen(payload)) == 0);
    CHECK(plain[strlen(payload)] == 0x02);
    EVP_PKEY_free(ua);
}

static void test_subscriptions(tg_push_t *push)
{
    uint8_t ua_pub[65];
    EVP_PKEY *ua = ua_keygen(ua_pub);
    CHECK(ua != NULL);
    if (ua == NULL) {
        return;
    }
    char p256dh[128];
    char auth_b64[64];
    uint8_t auth[16];
    for (size_t i = 0; i < sizeof(auth); i++) {
        auth[i] = (uint8_t)(0xA0u + i);
    }
    CHECK(tg_base64_encode(ua_pub, sizeof(ua_pub), p256dh, sizeof(p256dh)) == TG_OK);
    CHECK(tg_base64_encode(auth, sizeof(auth), auth_b64, sizeof(auth_b64)) == TG_OK);
    for (char *p = p256dh; *p != '\0'; p++) {
        if (*p == '+') {
            *p = '-';
        } else if (*p == '/') {
            *p = '_';
        }
    }
    for (char *p = p256dh; *p != '\0'; p++) {
        if (*p == '=') {
            *p = '\0';
            break;
        }
    }
    for (char *p = auth_b64; *p != '\0'; p++) {
        if (*p == '+') {
            *p = '-';
        } else if (*p == '/') {
            *p = '_';
        }
    }
    for (char *p = auth_b64; *p != '\0'; p++) {
        if (*p == '=') {
            *p = '\0';
            break;
        }
    }

    char json[1024];
    const int n = snprintf(json, sizeof(json),
                           "{\"endpoint\":\"https://push.example.com/sub/1\","
                           "\"keys\":{\"p256dh\":\"%s\",\"auth\":\"%s\"}}",
                           p256dh, auth_b64);
    CHECK(n > 0 && (size_t)n < sizeof(json));
    CHECK(tg_push_add_subscription(push, json, strlen(json)) == TG_OK);
    CHECK(tg_push_add_subscription(push, json, strlen(json)) == TG_OK);
    const char bad_sub[] = "{\"endpoint\":\"http://bad\"}";
    CHECK(tg_push_add_subscription(push, bad_sub, sizeof(bad_sub) - 1u) != TG_OK);
    CHECK(tg_push_remove_subscription(push, "https://push.example.com/sub/1") == TG_OK);
    CHECK(tg_push_remove_subscription(push, "https://push.example.com/sub/1") == TG_ERR_NOTFOUND);
    EVP_PKEY_free(ua);
}

typedef struct {
    tg_httpd_t *srv;
    volatile sig_atomic_t stop;
} server_arg_t;

static void *server_thread(void *p)
{
    server_arg_t *arg = p;
    (void)tg_httpd_run(arg->srv, &arg->stop);
    return NULL;
}

static int connect_port(uint16_t port)
{
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        (void)close(fd);
        return -1;
    }
    struct timeval tv = { 2, 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return fd;
}

static size_t request(uint16_t port, const char *raw, size_t raw_len, char *out, size_t out_size)
{
    const int fd = connect_port(port);
    if (fd < 0) {
        return 0;
    }
    size_t off = 0;
    while (off < raw_len) {
        const ssize_t n = send(fd, raw + off, raw_len - off, 0);
        if (n <= 0) {
            (void)close(fd);
            return 0;
        }
        off += (size_t)n;
    }
    size_t total = 0;
    while (total + 1u < out_size) {
        const ssize_t n = recv(fd, out + total, out_size - 1u - total, 0);
        if (n <= 0) {
            break;
        }
        total += (size_t)n;
    }
    out[total] = '\0';
    (void)close(fd);
    return total;
}

static void test_http(const char *web_dir)
{
    tg_vfs_t *vfs = NULL;
    CHECK(tg_vfs_load_dir(web_dir, &vfs) == TG_OK);
    CHECK(vfs != NULL);
    if (vfs == NULL) {
        return;
    }
    tg_push_t *push = tg_push_create(NULL, "mailto:test@example.com");
    CHECK(push != NULL);
    if (push == NULL) {
        tg_vfs_release(vfs);
        return;
    }

    tg_httpd_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.host = "127.0.0.1";
    cfg.port = 0;
    cfg.vfs = vfs;
    cfg.push = push;
    tg_httpd_t *srv = tg_httpd_create(&cfg);
    CHECK(srv != NULL);
    if (srv == NULL) {
        tg_push_destroy(push);
        tg_vfs_release(vfs);
        return;
    }
    const uint16_t port = tg_httpd_port(srv);
    CHECK(port != 0);
    server_arg_t arg = { srv, 0 };
    pthread_t thread;
    CHECK(pthread_create(&thread, NULL, server_thread, &arg) == 0);
    (void)usleep(50000);

    char resp[4096];
    const char *vapid_req = "GET /api/push/vapid HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    size_t len = request(port, vapid_req, strlen(vapid_req), resp, sizeof(resp));
    CHECK(len > 0);
    CHECK(strstr(resp, "HTTP/1.1 200 OK") != NULL);
    CHECK(strstr(resp, "\"key\":\"") != NULL);

    const char *bad = "POST /api/push/subscribe HTTP/1.1\r\nHost: x\r\n"
                      "Connection: close\r\nContent-Length: 2\r\n\r\n{}";
    len = request(port, bad, strlen(bad), resp, sizeof(resp));
    CHECK(strstr(resp, "HTTP/1.1 400 Bad Request") != NULL);

    arg.stop = 1;
    (void)pthread_join(thread, NULL);
    tg_httpd_destroy(srv);
    tg_push_destroy(push);
    tg_vfs_release(vfs);
}

int main(void)
{
    char dir[] = "/tmp/tgpwa-push-test-XXXXXX";
    if (mkdtemp(dir) == NULL) {
        (void)fprintf(stderr, "test_push: mkdtemp failed\n");
        return 1;
    }
    char index_path[1024];
    (void)snprintf(index_path, sizeof(index_path), "%s/index.html", dir);
    FILE *f = fopen(index_path, "wb");
    if (f != NULL) {
        (void)fwrite("<!doctype html><title>t</title>", 1, 28, f);
        (void)fclose(f);
    }

    tg_push_t *push = tg_push_create(NULL, "mailto:test@example.com");
    CHECK(push != NULL);
    if (push != NULL) {
        CHECK(tg_push_enabled(push));
        test_vapid_jwt(push);
        test_subscriptions(push);
        test_encrypt_roundtrip();
        tg_push_destroy(push);
    }
    test_http(dir);

    if (g_failures != 0) {
        (void)fprintf(stderr, "test_push: %d failure(s)\n", g_failures);
        return 1;
    }
    return 0;
}

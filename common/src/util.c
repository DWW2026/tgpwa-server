/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/util.h"

#include <limits.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <string.h>
#include <time.h>

static const char k_b64_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

const char *tg_status_str(tg_status_t st)
{
    switch (st) {
    case TG_OK:
        return "ok";
    case TG_ERR_INVAL:
        return "invalid argument";
    case TG_ERR_NOMEM:
        return "out of memory";
    case TG_ERR_IO:
        return "i/o error";
    case TG_ERR_AGAIN:
        return "try again";
    case TG_ERR_TOOBIG:
        return "value too large";
    case TG_ERR_FORMAT:
        return "malformed input";
    case TG_ERR_STATE:
        return "invalid state";
    case TG_ERR_AUTH:
        return "authentication failed";
    case TG_ERR_SIG:
        return "signature verification failed";
    case TG_ERR_EXPIRED:
        return "expired";
    case TG_ERR_UNSUPPORTED:
        return "unsupported";
    default:
        return "unknown error";
    }
}

bool tg_str_eq(tg_str_t a, tg_str_t b)
{
    if (a.len != b.len) {
        return false;
    }
    if (a.len == 0) {
        return true;
    }
    if (a.data == NULL || b.data == NULL) {
        return false;
    }
    return memcmp(a.data, b.data, a.len) == 0;
}

bool tg_str_eq_cstr(tg_str_t a, const char *b)
{
    return tg_str_eq(a, tg_str(b));
}

bool tg_str_has_prefix(tg_str_t s, const char *prefix)
{
    const size_t n = strlen(prefix);
    if (s.len < n || s.data == NULL) {
        return false;
    }
    return memcmp(s.data, prefix, n) == 0;
}

uint64_t tg_now_ms(void)
{
    struct timespec ts;
    (void)clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

uint64_t tg_now_mono_ms(void)
{
    struct timespec ts;
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000L);
}

bool tg_parse_u64(tg_str_t s, uint64_t *out)
{
    if (out == NULL || s.len == 0 || s.len > 20 || s.data == NULL) {
        return false;
    }
    uint64_t value = 0;
    for (size_t i = 0; i < s.len; i++) {
        const uint8_t c = s.data[i];
        if (c < (uint8_t)'0' || c > (uint8_t)'9') {
            return false;
        }
        const uint64_t digit = (uint64_t)(c - (uint8_t)'0');
        if (value > (UINT64_MAX - digit) / 10u) {
            return false;
        }
        value = value * 10u + digit;
    }
    *out = value;
    return true;
}

tg_status_t tg_hex_encode(const uint8_t *in, size_t len, char *out, size_t out_size)
{
    static const char digits[] = "0123456789abcdef";
    if ((in == NULL && len != 0) || out == NULL || out_size < len * 2u + 1u) {
        return TG_ERR_TOOBIG;
    }
    for (size_t i = 0; i < len; i++) {
        out[i * 2u] = digits[in[i] >> 4];
        out[i * 2u + 1u] = digits[in[i] & 0x0fu];
    }
    out[len * 2u] = '\0';
    return TG_OK;
}

static int hex_value(uint8_t c)
{
    if (c >= (uint8_t)'0' && c <= (uint8_t)'9') {
        return (int)(c - (uint8_t)'0');
    }
    if (c >= (uint8_t)'a' && c <= (uint8_t)'f') {
        return (int)(c - (uint8_t)'a') + 10;
    }
    if (c >= (uint8_t)'A' && c <= (uint8_t)'F') {
        return (int)(c - (uint8_t)'A') + 10;
    }
    return -1;
}

tg_status_t tg_hex_decode(tg_str_t in, uint8_t *out, size_t out_size, size_t *out_len)
{
    if (in.data == NULL || out == NULL || out_len == NULL || (in.len % 2u) != 0u) {
        return TG_ERR_FORMAT;
    }
    const size_t need = in.len / 2u;
    if (need > out_size) {
        return TG_ERR_TOOBIG;
    }
    for (size_t i = 0; i < need; i++) {
        const int hi = hex_value(in.data[i * 2u]);
        const int lo = hex_value(in.data[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            return TG_ERR_FORMAT;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = need;
    return TG_OK;
}

tg_status_t tg_base64_encode(const uint8_t *in, size_t len, char *out, size_t out_size)
{
    if ((in == NULL && len != 0) || out == NULL) {
        return TG_ERR_INVAL;
    }
    const size_t need = 4u * ((len + 2u) / 3u);
    if (out_size < need + 1u) {
        return TG_ERR_TOOBIG;
    }

    size_t o = 0;
    size_t i = 0;
    for (; i + 2u < len; i += 3u) {
        const uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1u] << 8) | in[i + 2u];
        out[o++] = k_b64_alphabet[(v >> 18) & 0x3fu];
        out[o++] = k_b64_alphabet[(v >> 12) & 0x3fu];
        out[o++] = k_b64_alphabet[(v >> 6) & 0x3fu];
        out[o++] = k_b64_alphabet[v & 0x3fu];
    }
    if (i < len) {
        uint32_t v = (uint32_t)in[i] << 16;
        const bool two = (i + 1u < len);
        if (two) {
            v |= (uint32_t)in[i + 1u] << 8;
        }
        out[o++] = k_b64_alphabet[(v >> 18) & 0x3fu];
        out[o++] = k_b64_alphabet[(v >> 12) & 0x3fu];
        out[o++] = two ? k_b64_alphabet[(v >> 6) & 0x3fu] : '=';
        out[o++] = '=';
    }
    out[o] = '\0';
    return TG_OK;
}

static int b64_value(uint8_t c)
{
    if (c >= (uint8_t)'A' && c <= (uint8_t)'Z') {
        return (int)(c - (uint8_t)'A');
    }
    if (c >= (uint8_t)'a' && c <= (uint8_t)'z') {
        return (int)(c - (uint8_t)'a') + 26;
    }
    if (c >= (uint8_t)'0' && c <= (uint8_t)'9') {
        return (int)(c - (uint8_t)'0') + 52;
    }
    if (c == (uint8_t)'+') {
        return 62;
    }
    if (c == (uint8_t)'/') {
        return 63;
    }
    return -1;
}

tg_status_t tg_base64_decode(tg_str_t in, uint8_t *out, size_t out_size, size_t *out_len)
{
    if (in.data == NULL || out == NULL || out_len == NULL) {
        return TG_ERR_INVAL;
    }
    if (in.len == 0) {
        *out_len = 0;
        return TG_OK;
    }
    if ((in.len % 4u) != 0u) {
        return TG_ERR_FORMAT;
    }

    size_t padding = 0;
    if (in.data[in.len - 1u] == (uint8_t)'=') {
        padding++;
        if (in.data[in.len - 2u] == (uint8_t)'=') {
            padding++;
        }
    }
    const size_t need = (in.len / 4u) * 3u - padding;
    if (need > out_size) {
        return TG_ERR_TOOBIG;
    }

    size_t o = 0;
    for (size_t i = 0; i < in.len; i += 4u) {
        int v[4];
        for (size_t k = 0; k < 4u; k++) {
            const uint8_t c = in.data[i + k];
            if (c == (uint8_t)'=') {
                v[k] = -2;
            } else {
                v[k] = b64_value(c);
                if (v[k] < 0) {
                    return TG_ERR_FORMAT;
                }
            }
        }
        if (v[0] < 0 || v[1] < 0) {
            return TG_ERR_FORMAT;
        }
        if (v[2] == -2 && v[3] != -2) {
            return TG_ERR_FORMAT;
        }
        if (v[2] < -2 || v[3] < -2) {
            return TG_ERR_FORMAT;
        }
        if ((v[2] == -2 || v[3] == -2) && i + 4u != in.len) {
            return TG_ERR_FORMAT;
        }

        const uint32_t quad = ((uint32_t)v[0] << 18) | ((uint32_t)v[1] << 12) |
                              ((uint32_t)(v[2] < 0 ? 0 : v[2]) << 6) |
                              (uint32_t)(v[3] < 0 ? 0 : v[3]);
        if (o < need) {
            out[o++] = (uint8_t)((quad >> 16) & 0xffu);
        }
        if (o < need) {
            out[o++] = (uint8_t)((quad >> 8) & 0xffu);
        }
        if (o < need) {
            out[o++] = (uint8_t)(quad & 0xffu);
        }
    }
    *out_len = o;
    return TG_OK;
}

tg_status_t tg_sha256(const void *data, size_t len, uint8_t out[32])
{
    if ((data == NULL && len != 0) || out == NULL) {
        return TG_ERR_INVAL;
    }
    unsigned int out_len = 0;
    if (EVP_Digest(data, len, out, &out_len, EVP_sha256(), NULL) != 1 || out_len != 32u) {
        return TG_ERR_IO;
    }
    return TG_OK;
}

tg_status_t tg_sha256_hex(const void *data, size_t len, char out[65])
{
    uint8_t digest[32];
    const tg_status_t st = tg_sha256(data, len, digest);
    if (st != TG_OK) {
        return st;
    }
    return tg_hex_encode(digest, sizeof(digest), out, 65);
}

tg_status_t tg_hmac_sha256(const void *key, size_t key_len, const void *data, size_t data_len,
                           uint8_t out[32])
{
    if ((key == NULL && key_len != 0) || (data == NULL && data_len != 0) || out == NULL) {
        return TG_ERR_INVAL;
    }

    EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    if (mac == NULL) {
        return TG_ERR_IO;
    }
    EVP_MAC_CTX *mctx = EVP_MAC_CTX_new(mac);
    if (mctx == NULL) {
        EVP_MAC_free(mac);
        return TG_ERR_IO;
    }

    char digest_name[] = "SHA256";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest_name, 0),
        OSSL_PARAM_construct_end(),
    };

    size_t out_len = 0;
    tg_status_t st = TG_ERR_IO;
    if (EVP_MAC_init(mctx, key, key_len, params) == 1 &&
        EVP_MAC_update(mctx, data, data_len) == 1 && EVP_MAC_final(mctx, out, &out_len, 32) == 1 &&
        out_len == 32u) {
        st = TG_OK;
    }

    EVP_MAC_CTX_free(mctx);
    EVP_MAC_free(mac);
    return st;
}

bool tg_constant_time_eq(const void *a, const void *b, size_t len)
{
    if (a == NULL || b == NULL) {
        return false;
    }
    return CRYPTO_memcmp(a, b, len) == 0;
}

tg_status_t tg_random_bytes(void *out, size_t len)
{
    if (out == NULL || len > (size_t)INT_MAX) {
        return TG_ERR_INVAL;
    }
    if (RAND_bytes((unsigned char *)out, (int)len) != 1) {
        return TG_ERR_IO;
    }
    return TG_OK;
}

bool tg_path_is_safe(tg_str_t path)
{
    if (path.data == NULL || path.len == 0 || path.len > TG_MAX_PATH_BYTES) {
        return false;
    }
    if (path.data[0] != (uint8_t)'/') {
        return false;
    }
    for (size_t i = 0; i < path.len; i++) {
        const uint8_t c = path.data[i];
        if (c < 0x20u || c == 0x7fu || c == (uint8_t)'\\' || c == (uint8_t)'%' ||
            c == (uint8_t)'?' || c == (uint8_t)'#') {
            return false;
        }
    }
    for (size_t i = 0; i + 1u < path.len; i++) {
        if (path.data[i] == (uint8_t)'/' && path.data[i + 1u] == (uint8_t)'/') {
            return false;
        }
    }
    for (size_t i = 0; i + 2u < path.len; i++) {
        if (path.data[i] == (uint8_t)'/' && path.data[i + 1u] == (uint8_t)'.' &&
            path.data[i + 2u] == (uint8_t)'.') {
            if (i + 3u == path.len || path.data[i + 3u] == (uint8_t)'/') {
                return false;
            }
        }
    }
    return true;
}

size_t tg_strlcpy(char *dst, const char *src, size_t dst_size)
{
    if (src == NULL) {
        if (dst != NULL && dst_size > 0) {
            dst[0] = '\0';
        }
        return 0;
    }
    const size_t src_len = strlen(src);
    if (dst != NULL && dst_size > 0) {
        const size_t copy = TG_MIN(src_len, dst_size - 1u);
        memcpy(dst, src, copy);
        dst[copy] = '\0';
    }
    return src_len;
}

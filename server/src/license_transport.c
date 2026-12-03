/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/license_transport.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include "tgpwa/log.h"
#include "tgpwa/util.h"

#define TG_LICENSE_CONN_MAX 300u
#define TG_LICENSE_HEADER_MAX 2048u
#define TG_LICENSE_EXTRA_MAX 16384u

tg_status_t tg_license_https_cert_fingerprint(const char *cert_file,
                                              char out[TG_LICENSE_CERT_HEX_LEN])
{
    if (cert_file == NULL || out == NULL) {
        return TG_ERR_INVAL;
    }
    FILE *f = fopen(cert_file, "r");
    if (f == NULL) {
        return TG_ERR_IO;
    }
    X509 *cert = PEM_read_X509(f, NULL, NULL, NULL);
    (void)fclose(f);
    if (cert == NULL) {
        return TG_ERR_FORMAT;
    }
    const int der_len = i2d_X509(cert, NULL);
    if (der_len <= 0) {
        X509_free(cert);
        return TG_ERR_FORMAT;
    }
    unsigned char *der = OPENSSL_malloc((size_t)der_len);
    if (der == NULL) {
        X509_free(cert);
        return TG_ERR_NOMEM;
    }
    unsigned char *cursor = der;
    (void)i2d_X509(cert, &cursor);
    X509_free(cert);
    const tg_status_t st = tg_sha256_hex(der, (size_t)der_len, out);
    OPENSSL_free(der);
    return st;
}

void tg_license_https_config_init(tg_license_https_config_t *cfg)
{
    if (cfg == NULL) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->timeout_ms = 15000;
}

typedef struct {
    char host[256];
    char port[8];
    const char *path;
} parsed_url_t;

static bool parse_url(const char *url, parsed_url_t *out)
{
    if (url == NULL || out == NULL || strncmp(url, "https://", 8u) != 0) {
        return false;
    }
    const char *p = url + 8u;
    const char *slash = strchr(p, '/');
    const char *host_end = (slash != NULL) ? slash : p + strlen(p);
    const char *colon = memchr(p, ':', (size_t)(host_end - p));
    const size_t host_len = (colon != NULL) ? (size_t)(colon - p) : (size_t)(host_end - p);
    if (host_len == 0 || host_len >= sizeof(out->host)) {
        return false;
    }
    memcpy(out->host, p, host_len);
    out->host[host_len] = '\0';
    if (colon != NULL) {
        const size_t port_len = (size_t)(host_end - colon - 1);
        if (port_len == 0 || port_len >= sizeof(out->port)) {
            return false;
        }
        memcpy(out->port, colon + 1, port_len);
        out->port[port_len] = '\0';
    } else {
        (void)tg_strlcpy(out->port, "443", sizeof(out->port));
    }
    out->path = (slash != NULL) ? slash : "/";
    return true;
}

static const char *find_headers_end(const char *buf, size_t len)
{
    for (size_t i = 0; i + 3u < len; i++) {
        if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') {
            return buf + i + 4u;
        }
    }
    return NULL;
}

static tg_status_t decode_chunked(const char *in, size_t len, char *out, size_t out_size,
                                  size_t *out_len)
{
    size_t i = 0;
    size_t o = 0;
    while (i < len) {
        size_t line_end = i;
        while (line_end + 1u < len && !(in[line_end] == '\r' && in[line_end + 1u] == '\n')) {
            line_end++;
        }
        if (line_end + 1u >= len) {
            return TG_ERR_FORMAT;
        }
        char size_buf[16];
        const size_t size_len = line_end - i;
        if (size_len == 0 || size_len >= sizeof(size_buf)) {
            return TG_ERR_FORMAT;
        }
        memcpy(size_buf, in + i, size_len);
        size_buf[size_len] = '\0';
        char *semi = strchr(size_buf, ';');
        if (semi != NULL) {
            *semi = '\0';
        }
        char *endptr = NULL;
        const unsigned long chunk = strtoul(size_buf, &endptr, 16);
        if (endptr == size_buf) {
            return TG_ERR_FORMAT;
        }
        i = line_end + 2u;
        if (chunk == 0) {
            break;
        }
        if (chunk > len - i) {
            return TG_ERR_FORMAT;
        }
        if (o + chunk + 1u > out_size) {
            return TG_ERR_TOOBIG;
        }
        memcpy(out + o, in + i, chunk);
        o += chunk;
        i += chunk;
        if (i + 1u < len && in[i] == '\r' && in[i + 1u] == '\n') {
            i += 2u;
        }
    }
    out[o] = '\0';
    *out_len = o;
    return TG_OK;
}

static void lower_hex(char *s)
{
    for (char *p = s; p != NULL && *p != '\0'; p++) {
        if (*p >= 'A' && *p <= 'F') {
            *p = (char)(*p - 'A' + 'a');
        }
    }
}

static tg_status_t check_spki_pin(SSL *ssl, const char *pin_hex)
{
    if (pin_hex == NULL || pin_hex[0] == '\0') {
        return TG_OK;
    }
    char expected[TG_LICENSE_SPKI_HEX_LEN];
    if (!tg_license_is_hex(pin_hex, 64u)) {
        return TG_ERR_INVAL;
    }
    (void)tg_strlcpy(expected, pin_hex, sizeof(expected));
    lower_hex(expected);

    X509 *cert = SSL_get1_peer_certificate(ssl);
    if (cert == NULL) {
        return TG_ERR_AUTH;
    }
    EVP_PKEY *pk = X509_get_pubkey(cert);
    X509_free(cert);
    if (pk == NULL) {
        return TG_ERR_AUTH;
    }
    const int der_len = i2d_PUBKEY(pk, NULL);
    if (der_len <= 0) {
        EVP_PKEY_free(pk);
        return TG_ERR_AUTH;
    }
    unsigned char *der = OPENSSL_malloc((size_t)der_len);
    if (der == NULL) {
        EVP_PKEY_free(pk);
        return TG_ERR_NOMEM;
    }
    unsigned char *cursor = der;
    (void)i2d_PUBKEY(pk, &cursor);
    EVP_PKEY_free(pk);

    uint8_t digest[32];
    tg_status_t st = tg_sha256(der, (size_t)der_len, digest);
    OPENSSL_free(der);
    if (st != TG_OK) {
        return st;
    }
    char actual[TG_LICENSE_SPKI_HEX_LEN];
    st = tg_hex_encode(digest, sizeof(digest), actual, sizeof(actual));
    if (st != TG_OK) {
        return st;
    }
    lower_hex(actual);
    return tg_constant_time_eq(actual, expected, 64u) ? TG_OK : TG_ERR_AUTH;
}

static tg_status_t write_all(SSL *ssl, const void *data, size_t len)
{
    const uint8_t *p = data;
    size_t off = 0;
    while (off < len) {
        const int n = SSL_write(ssl, p + off, (int)(len - off));
        if (n <= 0) {
            return TG_ERR_IO;
        }
        off += (size_t)n;
    }
    return TG_OK;
}

tg_status_t tg_license_https_transport(void *user, const char *method, const char *url,
                                       const char *content_type, const uint8_t *body,
                                       size_t body_len, char *resp, size_t resp_size,
                                       size_t *resp_len)
{
    tg_license_https_config_t *cfg = user;
    if (cfg == NULL || method == NULL || url == NULL || resp == NULL || resp_size == 0 ||
        (body != NULL && body_len > 0 && body_len > 64u * 1024u)) {
        return TG_ERR_INVAL;
    }
    if (strcmp(method, "POST") != 0 && strcmp(method, "GET") != 0) {
        return TG_ERR_INVAL;
    }
    parsed_url_t parsed;
    if (!parse_url(url, &parsed)) {
        return TG_ERR_INVAL;
    }

    tg_status_t st = TG_ERR_IO;
    SSL_CTX *ctx = NULL;
    BIO *bio = NULL;
    SSL *ssl = NULL;
    char *raw = NULL;

    OPENSSL_init_ssl(0, NULL);
    ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) {
        goto done;
    }
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
        goto done;
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    if (cfg->ca_file[0] != '\0') {
        if (SSL_CTX_load_verify_locations(ctx, cfg->ca_file, NULL) != 1) {
            st = TG_ERR_IO;
            goto done;
        }
    } else if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
        goto done;
    }
    if (cfg->cert_file[0] != '\0') {
        if (SSL_CTX_use_certificate_chain_file(ctx, cfg->cert_file) != 1) {
            st = TG_ERR_AUTH;
            goto done;
        }
    }
    if (cfg->key_file[0] != '\0') {
        if (SSL_CTX_use_PrivateKey_file(ctx, cfg->key_file, SSL_FILETYPE_PEM) != 1) {
            st = TG_ERR_AUTH;
            goto done;
        }
    }
    if (cfg->cert_file[0] != '\0' && cfg->key_file[0] != '\0' &&
        SSL_CTX_check_private_key(ctx) != 1) {
        st = TG_ERR_AUTH;
        goto done;
    }

    bio = BIO_new_ssl_connect(ctx);
    if (bio == NULL) {
        goto done;
    }
    char conn[TG_LICENSE_CONN_MAX];
    const int cn = snprintf(conn, sizeof(conn), "%s:%s", parsed.host, parsed.port);
    if (cn < 0 || (size_t)cn >= sizeof(conn)) {
        goto done;
    }
    BIO_set_conn_hostname(bio, conn);
    if (BIO_get_ssl(bio, &ssl) != 1 || ssl == NULL) {
        goto done;
    }
    (void)SSL_set_tlsext_host_name(ssl, parsed.host);
    struct in_addr addr4;
    struct in6_addr addr6;
    if (inet_pton(AF_INET, parsed.host, &addr4) == 1 ||
        inet_pton(AF_INET6, parsed.host, &addr6) == 1) {
        if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), parsed.host) != 1) {
            goto done;
        }
    } else if (SSL_set1_host(ssl, parsed.host) != 1) {
        goto done;
    }

    if (BIO_do_connect(bio) != 1) {
        st = TG_ERR_IO;
        goto done;
    }
    if (SSL_get_verify_result(ssl) != X509_V_OK) {
        st = TG_ERR_AUTH;
        goto done;
    }
    st = check_spki_pin(ssl, cfg->pinned_spki_sha256);
    if (st != TG_OK) {
        goto done;
    }

    int fd = -1;
    if (BIO_get_fd(bio, &fd) >= 0 && fd >= 0 && cfg->timeout_ms > 0) {
        struct timeval tv;
        tv.tv_sec = cfg->timeout_ms / 1000;
        tv.tv_usec = (cfg->timeout_ms % 1000) * 1000;
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }

    char header[TG_LICENSE_HEADER_MAX];
    const int hn = snprintf(header, sizeof(header),
                            "%s %s HTTP/1.1\r\n"
                            "Host: %s\r\n"
                            "Content-Type: %s\r\n"
                            "Content-Length: %zu\r\n"
                            "Connection: close\r\n\r\n",
                            method, parsed.path, parsed.host,
                            (content_type != NULL) ? content_type : "application/json", body_len);
    if (hn < 0 || (size_t)hn >= sizeof(header)) {
        st = TG_ERR_TOOBIG;
        goto done;
    }
    st = write_all(ssl, header, (size_t)hn);
    if (st != TG_OK) {
        goto done;
    }
    if (body_len > 0) {
        st = write_all(ssl, body, body_len);
        if (st != TG_OK) {
            goto done;
        }
    }

    const size_t cap = resp_size + TG_LICENSE_EXTRA_MAX;
    raw = malloc(cap);
    if (raw == NULL) {
        st = TG_ERR_NOMEM;
        goto done;
    }
    size_t total = 0;
    while (total + 1u < cap) {
        const int n = SSL_read(ssl, raw + total, (int)(cap - 1u - total));
        if (n <= 0) {
            break;
        }
        total += (size_t)n;
    }
    raw[total] = '\0';

    const char *body_start = find_headers_end(raw, total);
    if (body_start == NULL) {
        st = TG_ERR_FORMAT;
        goto done;
    }
    const size_t header_len = (size_t)(body_start - raw);
    char header_copy[TG_LICENSE_HEADER_MAX];
    const size_t copy_len = TG_MIN(header_len, sizeof(header_copy) - 1u);
    memcpy(header_copy, raw, copy_len);
    header_copy[copy_len] = '\0';

    size_t out_len = 0;
    if (strcasestr(header_copy, "transfer-encoding:") != NULL &&
        strcasestr(header_copy, "chunked") != NULL) {
        st = decode_chunked(body_start, total - header_len, resp, resp_size, &out_len);
        if (st != TG_OK) {
            goto done;
        }
    } else {
        out_len = total - header_len;
        if (out_len + 1u > resp_size) {
            st = TG_ERR_TOOBIG;
            goto done;
        }
        memcpy(resp, body_start, out_len);
        resp[out_len] = '\0';
    }
    if (resp_len != NULL) {
        *resp_len = out_len;
    }
    st = TG_OK;

done:
    if (st != TG_OK) {
        TG_LOG_DEBUG("license transport: ошибка %s (%s)", tg_status_str(st), url);
        if (resp_len != NULL) {
            *resp_len = 0;
        }
    }
    free(raw);
    if (bio != NULL) {
        BIO_free_all(bio);
    }
    if (ctx != NULL) {
        SSL_CTX_free(ctx);
    }
    return st;
}

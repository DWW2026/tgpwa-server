/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/api_credentials.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#include "tgpwa/secure.h"
#include "tgpwa/util.h"

static bool is_hex_char(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static bool is_hex32(const char *s)
{
    if (s == NULL) {
        return false;
    }
    for (size_t i = 0; i < 32u; i++) {
        if (!is_hex_char(s[i])) {
            return false;
        }
    }
    return s[32] == '\0';
}

const char *tg_api_mode_name(tg_api_mode_t mode)
{
    return (mode == TG_API_MODE_CUSTOM) ? "custom" : "default";
}

bool tg_api_mode_parse(const char *text, tg_api_mode_t *out)
{
    if (text == NULL || out == NULL) {
        return false;
    }
    if (strcasecmp(text, "custom") == 0) {
        *out = TG_API_MODE_CUSTOM;
        return true;
    }
    if (strcasecmp(text, "default") == 0) {
        *out = TG_API_MODE_DEFAULT;
        return true;
    }
    return false;
}

void tg_api_credentials_clear(tg_api_credentials_t *cred)
{
    if (cred == NULL) {
        return;
    }
    tg_secure_zero(cred, sizeof(*cred));
}

bool tg_api_credentials_valid(const tg_api_credentials_t *cred)
{
    if (cred == NULL) {
        return false;
    }
    return cred->api_id > 0 && cred->api_id <= 2147483647LL && is_hex32(cred->api_hash);
}

static tg_status_t write_atomic_0600(const char *path, const uint8_t *data, size_t len)
{
    char tmp[PATH_MAX];
    const int n = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    if (n < 0 || (size_t)n >= sizeof(tmp)) {
        return TG_ERR_TOOBIG;
    }
    const int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        return TG_ERR_IO;
    }
    size_t off = 0;
    while (off < len) {
        const ssize_t w = write(fd, data + off, len - off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) {
                continue;
            }
            (void)close(fd);
            (void)unlink(tmp);
            return TG_ERR_IO;
        }
        off += (size_t)w;
    }
    if (fsync(fd) != 0) {
        (void)close(fd);
        (void)unlink(tmp);
        return TG_ERR_IO;
    }
    if (close(fd) != 0) {
        (void)unlink(tmp);
        return TG_ERR_IO;
    }
    if (rename(tmp, path) != 0) {
        (void)unlink(tmp);
        return TG_ERR_IO;
    }
    return TG_OK;
}

static tg_status_t serialize(const tg_api_credentials_t *cred, char *out, size_t out_size)
{
    const int n = snprintf(out, out_size, "api_id=%lld\napi_hash=%s\n", (long long)cred->api_id,
                           cred->api_hash);
    if (n < 0 || (size_t)n >= out_size) {
        return TG_ERR_TOOBIG;
    }
    return TG_OK;
}

tg_status_t tg_api_credentials_save(const char *path, const uint8_t key[TG_AEAD_KEY_LEN],
                                    const tg_api_credentials_t *cred)
{
    if (path == NULL || path[0] == '\0' || key == NULL || !tg_api_credentials_valid(cred)) {
        return TG_ERR_INVAL;
    }
    char plain[TG_API_CRED_PLAIN_MAX];
    tg_status_t st = serialize(cred, plain, sizeof(plain));
    if (st != TG_OK) {
        return st;
    }

    uint8_t file[TG_API_CRED_MAGIC_LEN + TG_AEAD_NONCE_LEN + TG_API_CRED_PLAIN_MAX +
                 TG_AEAD_TAG_LEN];
    memcpy(file, TG_API_CRED_MAGIC, TG_API_CRED_MAGIC_LEN);
    uint8_t *nonce = file + TG_API_CRED_MAGIC_LEN;
    uint8_t *ct = nonce + TG_AEAD_NONCE_LEN;
    st = tg_random_bytes(nonce, TG_AEAD_NONCE_LEN);
    if (st != TG_OK) {
        tg_secure_zero(plain, sizeof(plain));
        return st;
    }
    size_t ct_len = 0;
    st = tg_aead_seal(key, nonce, TG_API_CRED_AAD, strlen(TG_API_CRED_AAD), plain, strlen(plain),
                      ct, sizeof(file) - (size_t)(ct - file), &ct_len);
    tg_secure_zero(plain, sizeof(plain));
    if (st != TG_OK) {
        return st;
    }
    return write_atomic_0600(path, file, (size_t)(ct - file) + ct_len);
}

static tg_status_t parse_plain(const char *text, tg_api_credentials_t *cred)
{
    tg_api_credentials_t next;
    memset(&next, 0, sizeof(next));

    const char *p = strstr(text, "api_id=");
    if (p == NULL) {
        return TG_ERR_FORMAT;
    }
    p += strlen("api_id=");
    char *end = NULL;
    errno = 0;
    const long long id = strtoll(p, &end, 10);
    if (errno != 0 || end == p || id <= 0 || id > 2147483647LL) {
        return TG_ERR_FORMAT;
    }
    next.api_id = (int64_t)id;

    p = strstr(text, "api_hash=");
    if (p == NULL) {
        return TG_ERR_FORMAT;
    }
    p += strlen("api_hash=");
    for (size_t i = 0; i < 32u; i++) {
        if (!is_hex_char(p[i])) {
            return TG_ERR_FORMAT;
        }
    }
    /* Строка в файле завершается \n, а не NUL. */
    if (p[32] != '\0' && p[32] != '\n' && p[32] != '\r') {
        return TG_ERR_FORMAT;
    }
    memcpy(next.api_hash, p, 32u);
    next.api_hash[32] = '\0';

    *cred = next;
    return TG_OK;
}

tg_status_t tg_api_credentials_load(const char *path, const uint8_t key[TG_AEAD_KEY_LEN],
                                    tg_api_credentials_t *cred)
{
    if (path == NULL || path[0] == '\0' || key == NULL || cred == NULL) {
        return TG_ERR_INVAL;
    }
    tg_api_credentials_clear(cred);

    const int fd = open(path, O_RDONLY);
    if (fd < 0) {
        return TG_ERR_IO;
    }
    struct stat sb;
    const size_t max_file =
        TG_API_CRED_MAGIC_LEN + TG_AEAD_NONCE_LEN + TG_API_CRED_PLAIN_MAX + TG_AEAD_TAG_LEN;
    if (fstat(fd, &sb) != 0 || sb.st_size <= 0 || (size_t)sb.st_size > max_file) {
        (void)close(fd);
        return TG_ERR_FORMAT;
    }
    uint8_t file[TG_API_CRED_MAGIC_LEN + TG_AEAD_NONCE_LEN + TG_API_CRED_PLAIN_MAX +
                 TG_AEAD_TAG_LEN];
    const size_t want = (size_t)sb.st_size;
    size_t off = 0;
    while (off < want) {
        const ssize_t r = read(fd, file + off, want - off);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) {
                continue;
            }
            (void)close(fd);
            return TG_ERR_IO;
        }
        off += (size_t)r;
    }
    (void)close(fd);

    if (memcmp(file, TG_API_CRED_MAGIC, TG_API_CRED_MAGIC_LEN) != 0) {
        return TG_ERR_FORMAT;
    }
    const uint8_t *nonce = file + TG_API_CRED_MAGIC_LEN;
    const uint8_t *ct = nonce + TG_AEAD_NONCE_LEN;
    const size_t ct_len = want - TG_API_CRED_MAGIC_LEN - TG_AEAD_NONCE_LEN;
    if (ct_len <= TG_AEAD_TAG_LEN) {
        return TG_ERR_FORMAT;
    }

    char plain[TG_API_CRED_PLAIN_MAX + 1u];
    size_t plain_len = 0;
    tg_status_t st = tg_aead_open(key, nonce, TG_API_CRED_AAD, strlen(TG_API_CRED_AAD), ct, ct_len,
                                  (uint8_t *)plain, sizeof(plain) - 1u, &plain_len);
    if (st != TG_OK) {
        tg_secure_zero(plain, sizeof(plain));
        return st;
    }
    plain[plain_len] = '\0';
    st = parse_plain(plain, cred);
    tg_secure_zero(plain, sizeof(plain));
    if (st != TG_OK) {
        tg_api_credentials_clear(cred);
    }
    return st;
}

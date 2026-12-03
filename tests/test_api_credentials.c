/* SPDX-License-Identifier: AGPL-3.0-only */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "tgpwa/api_credentials.h"

static int g_failures;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            g_failures++;                                                                          \
        }                                                                                          \
    } while (0)

static const char *const k_hash = "0123456789abcdef0123456789abcdef";

static void fill_key(uint8_t key[TG_AEAD_KEY_LEN], uint8_t seed)
{
    for (size_t i = 0; i < TG_AEAD_KEY_LEN; i++) {
        key[i] = (uint8_t)(seed + i);
    }
}

int main(void)
{
    /* Режимы. */
    tg_api_mode_t mode = TG_API_MODE_DEFAULT;
    CHECK(tg_api_mode_parse("custom", &mode) && mode == TG_API_MODE_CUSTOM);
    CHECK(tg_api_mode_parse("DEFAULT", &mode) && mode == TG_API_MODE_DEFAULT);
    CHECK(!tg_api_mode_parse("other", &mode));
    CHECK(strcmp(tg_api_mode_name(TG_API_MODE_CUSTOM), "custom") == 0);
    CHECK(strcmp(tg_api_mode_name(TG_API_MODE_DEFAULT), "default") == 0);

    /* Валидация. */
    tg_api_credentials_t cred;
    tg_api_credentials_clear(&cred);
    CHECK(!tg_api_credentials_valid(&cred));
    cred.api_id = 123456;
    (void)snprintf(cred.api_hash, sizeof(cred.api_hash), "%s", k_hash);
    CHECK(tg_api_credentials_valid(&cred));

    char dir[] = "/tmp/tgpwa-api-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char path[512];
    (void)snprintf(path, sizeof(path), "%s/api_credentials.bin", dir);

    uint8_t key[TG_AEAD_KEY_LEN];
    fill_key(key, 0x10);

    CHECK(tg_api_credentials_save(path, key, &cred) == TG_OK);

    struct stat sb;
    CHECK(stat(path, &sb) == 0);
    CHECK((sb.st_mode & 0777) == 0600);

    uint8_t magic[TG_API_CRED_MAGIC_LEN];
    const int fd = open(path, O_RDONLY);
    CHECK(fd >= 0);
    if (fd >= 0) {
        CHECK(read(fd, magic, sizeof(magic)) == (ssize_t)sizeof(magic));
        (void)close(fd);
    }
    CHECK(memcmp(magic, TG_API_CRED_MAGIC, TG_API_CRED_MAGIC_LEN) == 0);

    tg_api_credentials_t loaded;
    tg_api_credentials_clear(&loaded);
    CHECK(tg_api_credentials_load(path, key, &loaded) == TG_OK);
    CHECK(loaded.api_id == cred.api_id);
    CHECK(strcmp(loaded.api_hash, k_hash) == 0);

    /* Неверный ключ. */
    uint8_t wrong_key[TG_AEAD_KEY_LEN];
    fill_key(wrong_key, 0x20);
    tg_api_credentials_t bad;
    CHECK(tg_api_credentials_load(path, wrong_key, &bad) != TG_OK);

    /* Повреждение шифртекста. */
    uint8_t file_bytes[256];
    const int rfd = open(path, O_RDWR);
    CHECK(rfd >= 0);
    if (rfd >= 0) {
        const ssize_t got = read(rfd, file_bytes, sizeof(file_bytes));
        CHECK(got > (ssize_t)(TG_API_CRED_MAGIC_LEN + TG_AEAD_NONCE_LEN + 1));
        if (got > 0) {
            const off_t pos = (off_t)(TG_API_CRED_MAGIC_LEN + TG_AEAD_NONCE_LEN);
            file_bytes[pos] ^= 0x01u;
            CHECK(pwrite(rfd, &file_bytes[pos], 1, pos) == 1);
        }
        (void)close(rfd);
    }
    CHECK(tg_api_credentials_load(path, key, &bad) != TG_OK);

    /* Некорректные аргументы. */
    cred.api_hash[3] = '\0';
    CHECK(!tg_api_credentials_valid(&cred));
    CHECK(tg_api_credentials_save(path, key, &cred) == TG_ERR_INVAL);
    cred.api_id = 0;
    (void)snprintf(cred.api_hash, sizeof(cred.api_hash), "%s", k_hash);
    CHECK(tg_api_credentials_save(path, key, &cred) == TG_ERR_INVAL);

    CHECK(tg_api_credentials_load("/nonexistent/api_credentials.bin", key, &loaded) == TG_ERR_IO);

    (void)unlink(path);
    (void)rmdir(dir);

    if (g_failures != 0) {
        (void)fprintf(stderr, "test_api_credentials: %d failure(s)\n", g_failures);
        return 1;
    }
    (void)printf("test_api_credentials: ok\n");
    return 0;
}

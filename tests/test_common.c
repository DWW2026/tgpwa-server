/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tgpwa/arena.h"
#include "tgpwa/config.h"
#include "tgpwa/crypto.h"
#include "tgpwa/log.h"
#include "tgpwa/util.h"

static int g_failures;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            g_failures++;                                                                          \
        }                                                                                          \
    } while (0)

static void test_str_helpers(void)
{
    CHECK(tg_str_eq(tg_str("abc"), tg_str("abc")));
    CHECK(!tg_str_eq(tg_str("abc"), tg_str("abd")));
    CHECK(!tg_str_eq(tg_str("abc"), tg_str("ab")));
    CHECK(tg_str_eq_cstr(tg_str_n("abcdef", 3), "abc"));
    CHECK(tg_str_has_prefix(tg_str("/media/x"), "/media/"));
    CHECK(!tg_str_has_prefix(tg_str("/x"), "/media/"));
}

static void test_parse_u64(void)
{
    uint64_t v = 0;
    CHECK(tg_parse_u64(tg_str("0"), &v) && v == 0);
    CHECK(tg_parse_u64(tg_str("18446744073709551615"), &v) && v == UINT64_MAX);
    CHECK(!tg_parse_u64(tg_str("18446744073709551616"), &v));
    CHECK(!tg_parse_u64(tg_str("-1"), &v));
    CHECK(!tg_parse_u64(tg_str("12a"), &v));
    CHECK(!tg_parse_u64(tg_str(""), &v));
}

static void test_hex(void)
{
    const uint8_t raw[4] = { 0x00, 0x0f, 0xa5, 0xff };
    char hex[9];
    CHECK(tg_hex_encode(raw, sizeof(raw), hex, sizeof(hex)) == TG_OK);
    CHECK(strcmp(hex, "000fa5ff") == 0);

    uint8_t back[4];
    size_t back_len = 0;
    CHECK(tg_hex_decode(tg_str("000fa5ff"), back, sizeof(back), &back_len) == TG_OK);
    CHECK(back_len == 4 && memcmp(raw, back, 4) == 0);
    CHECK(tg_hex_decode(tg_str("000fa5f"), back, sizeof(back), &back_len) == TG_ERR_FORMAT);
    CHECK(tg_hex_decode(tg_str("zz"), back, sizeof(back), &back_len) == TG_ERR_FORMAT);
    CHECK(tg_hex_encode(raw, sizeof(raw), hex, 4) == TG_ERR_TOOBIG);
}

static void test_base64(void)
{
    char enc[64];
    CHECK(tg_base64_encode((const uint8_t *)"hello", 5, enc, sizeof(enc)) == TG_OK);
    CHECK(strcmp(enc, "aGVsbG8=") == 0);

    uint8_t dec[16];
    size_t dec_len = 0;
    CHECK(tg_base64_decode(tg_str(enc), dec, sizeof(dec), &dec_len) == TG_OK);
    CHECK(dec_len == 5 && memcmp(dec, "hello", 5) == 0);

    CHECK(tg_base64_encode((const uint8_t *)"ab", 2, enc, sizeof(enc)) == TG_OK);
    CHECK(strcmp(enc, "YWI=") == 0);
    CHECK(tg_base64_decode(tg_str("YWI="), dec, sizeof(dec), &dec_len) == TG_OK);
    CHECK(dec_len == 2 && memcmp(dec, "ab", 2) == 0);

    CHECK(tg_base64_decode(tg_str("Y"), dec, sizeof(dec), &dec_len) == TG_ERR_FORMAT);
    CHECK(tg_base64_decode(tg_str("Y=WI"), dec, sizeof(dec), &dec_len) == TG_ERR_FORMAT);
    CHECK(tg_base64_decode(tg_str("****"), dec, sizeof(dec), &dec_len) == TG_ERR_FORMAT);
    CHECK(tg_base64_decode(tg_str("YWI="), dec, 1, &dec_len) == TG_ERR_TOOBIG);
}

static void test_sha256(void)
{
    char hex[65];
    CHECK(tg_sha256_hex("abc", 3, hex) == TG_OK);
    CHECK(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    char empty_hex[65];
    CHECK(tg_sha256_hex("", 0, empty_hex) == TG_OK);
    CHECK(strcmp(empty_hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") ==
          0);
}

static void test_path_safety(void)
{
    CHECK(tg_path_is_safe(tg_str("/")));
    CHECK(tg_path_is_safe(tg_str("/index.html")));
    CHECK(tg_path_is_safe(tg_str("/assets/app.1234.js")));
    CHECK(!tg_path_is_safe(tg_str("index.html")));
    CHECK(!tg_path_is_safe(tg_str("/../etc/passwd")));
    CHECK(!tg_path_is_safe(tg_str("/a/../../b")));
    CHECK(!tg_path_is_safe(tg_str("/a//b")));
    CHECK(!tg_path_is_safe(tg_str("/a%2e%2e/b")));
    CHECK(!tg_path_is_safe(tg_str("/a\\b")));
    CHECK(!tg_path_is_safe(tg_str("/a?b=1")));
    CHECK(!tg_path_is_safe(tg_str_n("/a\0b", 4)));
}

static void test_arena(void)
{
    tg_arena_t arena;
    CHECK(tg_arena_init(&arena, 256) == TG_OK);

    char *a = tg_arena_strdup(&arena, "hello");
    CHECK(a != NULL && strcmp(a, "hello") == 0);

    int *nums = tg_arena_calloc(&arena, 16, sizeof(int), 8);
    CHECK(nums != NULL);
    for (int i = 0; i < 16; i++) {
        CHECK(nums[i] == 0);
    }

    void *big = tg_arena_alloc(&arena, 8192, 16);
    CHECK(big != NULL && ((uintptr_t)big % 16u) == 0);

    CHECK(tg_arena_alloc(&arena, 16, 32) == NULL); /* слишком строгое выравнивание */
    CHECK(tg_arena_bytes_used(&arena) >= 8192);

    tg_arena_destroy(&arena);
}

static void test_ed25519(void)
{
    tg_ed25519_keypair_t kp;
    CHECK(tg_ed25519_keygen(&kp) == TG_OK);

    const char msg[] = "tgpwa-receipt-payload";
    uint8_t sig[TG_ED25519_SIG_LEN];
    CHECK(tg_ed25519_sign(kp.sk, msg, sizeof(msg) - 1, sig) == TG_OK);
    CHECK(tg_ed25519_verify(kp.pk, msg, sizeof(msg) - 1, sig));

    /* Изменённое сообщение не проходит проверку. */
    char tampered[sizeof(msg)];
    memcpy(tampered, msg, sizeof(msg));
    tampered[0] = 'T';
    CHECK(!tg_ed25519_verify(kp.pk, tampered, sizeof(msg) - 1, sig));

    /* Изменённая подпись не проходит проверку. */
    sig[10] ^= 0x01u;
    CHECK(!tg_ed25519_verify(kp.pk, msg, sizeof(msg) - 1, sig));

    /* Детерминированный ключ из seed воспроизводим. */
    uint8_t seed[TG_ED25519_SK_LEN];
    memset(seed, 0x42, sizeof(seed));
    tg_ed25519_keypair_t a;
    tg_ed25519_keypair_t b;
    CHECK(tg_ed25519_from_seed(seed, &a) == TG_OK);
    CHECK(tg_ed25519_from_seed(seed, &b) == TG_OK);
    CHECK(memcmp(a.pk, b.pk, TG_ED25519_PK_LEN) == 0);
    CHECK(memcmp(a.sk, seed, TG_ED25519_SK_LEN) == 0);

    /* Два случайных ключа различаются. */
    tg_ed25519_keypair_t c;
    CHECK(tg_ed25519_keygen(&c) == TG_OK);
    CHECK(memcmp(c.pk, kp.pk, TG_ED25519_PK_LEN) != 0);
}

static void test_aead(void)
{
    uint8_t key[TG_AEAD_KEY_LEN];
    uint8_t nonce[TG_AEAD_NONCE_LEN];
    CHECK(tg_random_bytes(key, sizeof(key)) == TG_OK);
    CHECK(tg_random_bytes(nonce, sizeof(nonce)) == TG_OK);

    const char aad[] = "instance=abc;seq=42";
    const char plain[] = "api_hash:0123456789abcdef0123456789abcdef";
    uint8_t sealed[256];
    size_t sealed_len = 0;
    CHECK(tg_aead_seal(key, nonce, aad, sizeof(aad) - 1, plain, sizeof(plain) - 1, sealed,
                       sizeof(sealed), &sealed_len) == TG_OK);
    CHECK(sealed_len == sizeof(plain) - 1 + TG_AEAD_TAG_LEN);

    uint8_t opened[256];
    size_t opened_len = 0;
    CHECK(tg_aead_open(key, nonce, aad, sizeof(aad) - 1, sealed, sealed_len, opened, sizeof(opened),
                       &opened_len) == TG_OK);
    CHECK(opened_len == sizeof(plain) - 1);
    CHECK(memcmp(opened, plain, opened_len) == 0);

    /* Другой AAD — отказ. */
    CHECK(tg_aead_open(key, nonce, "other", 5, sealed, sealed_len, opened, sizeof(opened),
                       &opened_len) == TG_ERR_SIG);

    /* Порча шифротекста — отказ. */
    sealed[3] ^= 0x80u;
    CHECK(tg_aead_open(key, nonce, aad, sizeof(aad) - 1, sealed, sealed_len, opened, sizeof(opened),
                       &opened_len) == TG_ERR_SIG);
    sealed[3] ^= 0x80u;

    /* Слишком маленький буфер — отказ без записи. */
    CHECK(tg_aead_open(key, nonce, aad, sizeof(aad) - 1, sealed, sealed_len, opened, 4,
                       &opened_len) == TG_ERR_TOOBIG);
    CHECK(tg_aead_seal(key, nonce, NULL, 0, plain, sizeof(plain) - 1, sealed, 8, &sealed_len) ==
          TG_ERR_TOOBIG);

    /* Обрезанный шифротекст — отказ. */
    CHECK(tg_aead_open(key, nonce, NULL, 0, sealed, 8, opened, sizeof(opened), &opened_len) ==
          TG_ERR_FORMAT);

    /* Ключ из пароля детерминирован. */
    uint8_t salt[16];
    memset(salt, 0x11, sizeof(salt));
    uint8_t k1[TG_AEAD_KEY_LEN];
    uint8_t k2[TG_AEAD_KEY_LEN];
    CHECK(tg_aead_key_from_password("correct horse", salt, k1) == TG_OK);
    CHECK(tg_aead_key_from_password("correct horse", salt, k2) == TG_OK);
    CHECK(memcmp(k1, k2, TG_AEAD_KEY_LEN) == 0);
    uint8_t k3[TG_AEAD_KEY_LEN];
    CHECK(tg_aead_key_from_password("wrong horse", salt, k3) == TG_OK);
    CHECK(memcmp(k1, k3, TG_AEAD_KEY_LEN) != 0);

    tg_secure_zero(key, sizeof(key));
    tg_secure_zero(k1, sizeof(k1));
    tg_secure_zero(k2, sizeof(k2));
    tg_secure_zero(k3, sizeof(k3));
}

static void test_config(void)
{
    tg_config_t cfg;
    CHECK(tg_config_init(&cfg) == TG_OK);

    const char text[] = "# комментарий\n"
                        "listen_host = 127.0.0.1\n"
                        "listen_port = 8080   # инлайн-комментарий\n"
                        "enabled = true\n"
                        "\n"
                        "[license]\n"
                        "url = \"https://lic.example.com:8443\"\n"
                        "grace_days = 14\n"
                        "\n"
                        "[tdlib]\n"
                        "use_message_db = yes\n";

    CHECK(tg_config_parse(&cfg, text, sizeof(text) - 1, "test") == TG_OK);
    CHECK(tg_config_count(&cfg) == 6);

    CHECK(tg_str_eq_cstr(tg_str(tg_config_get(&cfg, "listen_host", NULL)), "127.0.0.1"));
    CHECK(tg_str_eq_cstr(tg_str(tg_config_get(&cfg, "license.url", NULL)),
                         "https://lic.example.com:8443"));
    CHECK(tg_config_get(&cfg, "missing", "fallback") != NULL);
    CHECK(strcmp(tg_config_get(&cfg, "missing", "fallback"), "fallback") == 0);

    uint64_t port = 0;
    CHECK(tg_config_get_u64(&cfg, "listen_port", 0, &port) && port == 8080);
    uint64_t grace = 0;
    CHECK(tg_config_get_u64(&cfg, "license.grace_days", 0, &grace) && grace == 14);
    CHECK(!tg_config_get_u64(&cfg, "absent", 7, &port) && port == 7);

    CHECK(tg_config_get_bool(&cfg, "enabled", false));
    CHECK(tg_config_get_bool(&cfg, "tdlib.use_message_db", false));
    CHECK(!tg_config_get_bool(&cfg, "absent", false));

    const char *url = NULL;
    CHECK(tg_config_require(&cfg, "license.url", &url) == TG_OK && url != NULL);
    CHECK(tg_config_require(&cfg, "license.absent", &url) == TG_ERR_INVAL);

    /* Дубликат: побеждает последнее значение. */
    tg_config_t dup;
    CHECK(tg_config_init(&dup) == TG_OK);
    CHECK(tg_config_parse(&dup, "a=1\na=2\n", sizeof("a=1\na=2\n") - 1, "dup") == TG_OK);
    CHECK(strcmp(tg_config_get(&dup, "a", ""), "2") == 0);
    tg_config_free(&dup);

    /* Ошибки разбора. */
    tg_config_t bad;
    CHECK(tg_config_init(&bad) == TG_OK);
    CHECK(tg_config_parse(&bad, "no_equals_sign\n", 15, "bad") == TG_ERR_FORMAT);
    tg_config_free(&bad);

    CHECK(tg_config_init(&bad) == TG_OK);
    CHECK(tg_config_parse(&bad, "[broken\n", 8, "bad") == TG_ERR_FORMAT);
    tg_config_free(&bad);

    CHECK(tg_config_init(&bad) == TG_OK);
    CHECK(tg_config_parse(&bad, "bad key = 1\n", 12, "bad") == TG_ERR_INVAL);
    tg_config_free(&bad);

    tg_config_free(&cfg);
}

int main(void)
{
    tg_log_set_level(TG_LOG_LEVEL_WARN);

    test_str_helpers();
    test_parse_u64();
    test_hex();
    test_base64();
    test_sha256();
    test_path_safety();
    test_arena();
    test_ed25519();
    test_aead();
    test_config();

    if (g_failures != 0) {
        (void)fprintf(stderr, "%d failure(s)\n", g_failures);
        return EXIT_FAILURE;
    }
    (void)printf("all common tests passed\n");
    return EXIT_SUCCESS;
}

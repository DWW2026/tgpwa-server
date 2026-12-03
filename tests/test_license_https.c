/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "tgpwa/license_client.h"
#include "tgpwa/license_transport.h"
#include "tgpwa/util.h"

static int g_failures;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            g_failures++;                                                                          \
        }                                                                                          \
    } while (0)

int main(int argc, char **argv)
{
    if (argc != 6) {
        (void)fprintf(stderr, "usage: %s URL CA CERT KEY CERT_SHA256\n", argv[0]);
        return 2;
    }
    const char *url = argv[1];
    const char *cert_hex = argv[5];

    char computed[TG_LICENSE_CERT_HEX_LEN];
    CHECK(tg_license_https_cert_fingerprint(argv[3], computed) == TG_OK);
    CHECK(strcmp(computed, cert_hex) == 0);

    tg_license_https_config_t cfg;
    tg_license_https_config_init(&cfg);
    (void)tg_strlcpy(cfg.ca_file, argv[2], sizeof(cfg.ca_file));
    (void)tg_strlcpy(cfg.cert_file, argv[3], sizeof(cfg.cert_file));
    (void)tg_strlcpy(cfg.key_file, argv[4], sizeof(cfg.key_file));
    cfg.timeout_ms = 5000;

    tg_license_client_t client;
    CHECK(tg_license_client_init(&client, url, cert_hex) == TG_OK);
    tg_license_client_set_transport(&client, tg_license_https_transport, &cfg);

    tg_license_state_t state;
    tg_license_state_clear(&state);
    const int64_t now = (int64_t)time(NULL);
    CHECK(tg_license_lease(&client, &state, "stable", now) == TG_OK);
    CHECK(state.valid);
    CHECK(strcmp(state.instance_id, "11111111-1111-4111-8111-111111111111") == 0);
    CHECK(state.api_id == 1234567);
    CHECK(strcmp(state.api_hash, "00112233445566778899aabbccddeeff") == 0);
    CHECK(strcmp(state.status, "active") == 0);

    CHECK(tg_license_heartbeat(&client, &state, "stable", now + 60) == TG_OK);
    CHECK(state.last_lease_at == now + 60);

    /* Неверный SPKI-пиннинг отвергается. */
    memset(cfg.pinned_spki_sha256, '0', 64);
    cfg.pinned_spki_sha256[64] = '\0';
    CHECK(tg_license_heartbeat(&client, &state, "stable", now + 120) == TG_ERR_AUTH);

    /* Неверный CA отвергается на этапе TLS. */
    cfg.pinned_spki_sha256[0] = '\0';
    (void)tg_strlcpy(cfg.ca_file, "/nonexistent/ca.pem", sizeof(cfg.ca_file));
    CHECK(tg_license_heartbeat(&client, &state, "stable", now + 180) != TG_OK);

    if (g_failures != 0) {
        (void)fprintf(stderr, "test_license_https: %d проверок провалено\n", g_failures);
        return 1;
    }
    (void)printf("test_license_https: ok\n");
    return 0;
}

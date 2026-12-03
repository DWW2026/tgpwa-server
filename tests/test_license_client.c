/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "tgpwa/crypto.h"
#include "tgpwa/license_client.h"
#include "tgpwa/util.h"

static int g_failures;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            g_failures++;                                                                          \
        }                                                                                          \
    } while (0)

static const char INSTANCE_ID[] = "11111111-1111-4111-8111-111111111111";
static const char CERT_HEX[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
static const char API_HASH[] = "00112233445566778899aabbccddeeff";

static void b64(const uint8_t *data, size_t len, char *out, size_t out_size)
{
    if (tg_base64_encode(data, len, out, out_size) != TG_OK) {
        out[0] = '\0';
    }
}

/* ------------------------------------------------------------------------- */
/* Mock-транспорт                                                            */
/* ------------------------------------------------------------------------- */

typedef struct {
    char path[64];
    char response[8192];
    char last_url[512];
    char last_body[2048];
    int calls;
} mock_t;

static tg_status_t mock_transport(void *user, const char *method, const char *url,
                                  const char *content_type, const uint8_t *body, size_t body_len,
                                  char *resp, size_t resp_size, size_t *resp_len)
{
    mock_t *m = user;
    (void)content_type;
    if (m == NULL || strcmp(method, "POST") != 0) {
        return TG_ERR_INVAL;
    }
    const size_t url_len = strlen(url);
    if (url_len >= sizeof(m->last_url) || body_len >= sizeof(m->last_body)) {
        return TG_ERR_TOOBIG;
    }
    memcpy(m->last_url, url, url_len + 1u);
    memcpy(m->last_body, body, body_len);
    m->last_body[body_len] = '\0';
    m->calls++;

    const size_t want = strlen(m->path);
    if (url_len < want || strcmp(url + url_len - want, m->path) != 0) {
        return TG_ERR_NOTFOUND;
    }
    const size_t resp_want = strlen(m->response);
    if (resp_want + 1u > resp_size) {
        return TG_ERR_TOOBIG;
    }
    memcpy(resp, m->response, resp_want + 1u);
    *resp_len = resp_want;
    return TG_OK;
}

static void mock_set_response(mock_t *m, const char *path, const char *response)
{
    (void)tg_strlcpy(m->path, path, sizeof(m->path));
    (void)tg_strlcpy(m->response, response, sizeof(m->response));
}

/* ------------------------------------------------------------------------- */
/* Проверки                                                                  */
/* ------------------------------------------------------------------------- */

static void test_mode(void)
{
    const int64_t now = 1800000000;
    tg_license_state_t s;
    tg_license_state_clear(&s);
    CHECK(tg_license_mode(&s, now) == TG_LICENSE_MODE_UNKNOWN);

    s.valid = true;
    tg_license_format_time(now + 3600, s.paid_until);
    tg_license_format_time(now - 1000, s.trial_ends_at);
    tg_license_format_time(now + 86400, s.grace_until);
    CHECK(tg_license_mode(&s, now) == TG_LICENSE_MODE_ACTIVE);

    s.paid_until[0] = '\0';
    tg_license_format_time(now + 60, s.trial_ends_at);
    CHECK(tg_license_mode(&s, now) == TG_LICENSE_MODE_ACTIVE);

    tg_license_format_time(now - 60, s.trial_ends_at);
    CHECK(tg_license_mode(&s, now) == TG_LICENSE_MODE_GRACE);

    tg_license_format_time(now - 10, s.grace_until);
    CHECK(tg_license_mode(&s, now) == TG_LICENSE_MODE_READONLY);

    CHECK(strcmp(tg_license_mode_name(TG_LICENSE_MODE_GRACE), "grace") == 0);
    CHECK(strcmp(tg_license_mode_name(TG_LICENSE_MODE_READONLY), "readonly") == 0);
}

static void test_receipt(void)
{
    tg_ed25519_keypair_t kp;
    CHECK(tg_ed25519_keygen(&kp) == TG_OK);

    const char receipt[] = "{\"seq\":42,\"instance_id\":\"11111111-1111-4111-8111-111111111111\","
                           "\"telegram_id\":123456789,\"paid_until\":\"2032-01-01T00:00:00Z\","
                           "\"trial_ends_at\":\"2027-01-01T00:00:00Z\","
                           "\"issued_at\":\"2026-12-01T00:00:00Z\",\"server_id\":\"lic-eu-1\"}";
    const char canonical[] = "lic-eu-1\n42\n11111111-1111-4111-8111-111111111111\n123456789\n"
                             "2032-01-01T00:00:00Z\n2027-01-01T00:00:00Z\n2026-12-01T00:00:00Z";
    uint8_t sig[TG_ED25519_SIG_LEN];
    CHECK(tg_ed25519_sign(kp.sk, canonical, strlen(canonical), sig) == TG_OK);
    char sig_b64[128];
    b64(sig, sizeof(sig), sig_b64, sizeof(sig_b64));
    CHECK(tg_license_verify_receipt(kp.pk, receipt, sig_b64) == TG_OK);

    const char tampered[] = "{\"seq\":42,\"instance_id\":\"11111111-1111-4111-8111-111111111111\","
                            "\"telegram_id\":123456789,\"paid_until\":\"2033-01-01T00:00:00Z\","
                            "\"trial_ends_at\":\"2027-01-01T00:00:00Z\","
                            "\"issued_at\":\"2026-12-01T00:00:00Z\",\"server_id\":\"lic-eu-1\"}";
    CHECK(tg_license_verify_receipt(kp.pk, tampered, sig_b64) == TG_ERR_SIG);
    CHECK(tg_license_verify_receipt(kp.pk, receipt, "not-base64") == TG_ERR_FORMAT);
    CHECK(tg_license_verify_receipt(kp.pk, "{}", sig_b64) == TG_ERR_FORMAT);
}

typedef struct {
    tg_ed25519_keypair_t root;
    char servers[512];
    char emergency[1024];
} emergency_fixture_t;

static void build_emergency(emergency_fixture_t *fx, uint64_t version, int64_t issued_at,
                            int64_t expires_at, const char *servers)
{
    char issued[TG_LICENSE_TS_LEN];
    char expires[TG_LICENSE_TS_LEN];
    tg_license_format_time(issued_at, issued);
    tg_license_format_time(expires_at, expires);
    (void)tg_strlcpy(fx->servers, servers, sizeof(fx->servers));

    char text[2048];
    const int n = snprintf(text, sizeof(text), "tgpwa-emergency-list-v1\n%llu\n%s\n%s\n%s",
                           (unsigned long long)version, issued, expires, servers);
    CHECK(n > 0 && (size_t)n < sizeof(text));
    uint8_t sig[TG_ED25519_SIG_LEN];
    CHECK(tg_ed25519_sign(fx->root.sk, text, (size_t)n, sig) == TG_OK);
    char sig_b64[128];
    b64(sig, sizeof(sig), sig_b64, sizeof(sig_b64));
    const int m = snprintf(fx->emergency, sizeof(fx->emergency),
                           "{\"version\":%llu,\"issued_at\":\"%s\",\"expires_at\":\"%s\","
                           "\"servers\":%s,\"sig\":\"%s\"}",
                           (unsigned long long)version, issued, expires, servers, sig_b64);
    CHECK(m > 0 && (size_t)m < sizeof(fx->emergency));
}

static void build_lease_response(char *out, size_t out_size, int64_t now,
                                 const char *emergency_json, bool include_receipt)
{
    char trial[TG_LICENSE_TS_LEN];
    char paid[TG_LICENSE_TS_LEN];
    char grace[TG_LICENSE_TS_LEN];
    tg_license_format_time(now - 86400, trial);
    tg_license_format_time(now + 86400 * 30, paid);
    tg_license_format_time(now + 86400 * 44, grace);
    const char *receipt =
        "\"receipt\":{\"seq\":42,\"instance_id\":\"11111111-1111-4111-8111-111111111111\","
        "\"telegram_id\":123456789,\"paid_until\":\"2032-01-01T00:00:00Z\","
        "\"trial_ends_at\":\"2027-01-01T00:00:00Z\","
        "\"issued_at\":\"2026-12-01T00:00:00Z\",\"server_id\":\"lic-eu-1\"},"
        "\"receipt_sig\":\"AAAA\"";
    const int n =
        snprintf(out, out_size,
                 "{\"protocol_version\":1,\"request_id\":\"22222222-2222-4222-8222-222222222222\","
                 "\"ok\":true,\"server_id\":\"lic-eu-1\",\"seq\":7,\"payload\":{"
                 "\"instance_id\":\"11111111-1111-4111-8111-111111111111\",\"status\":\"active\","
                 "\"trial_ends_at\":\"%s\",\"paid_until\":\"%s\",\"grace_until\":\"%s\","
                 "\"api\":{\"api_id\":1234567,\"api_hash\":\"%s\",\"source\":\"system\"},"
                 "\"bundle\":{\"version\":\"1.4.2\",\"sha256\":\"%s\",\"size\":123,"
                 "\"channel\":\"stable\",\"min_server_version\":\"0.1.0\"},"
                 "\"emergency_list\":%s,%s}}",
                 trial, paid, grace, API_HASH, CERT_HEX, emergency_json,
                 include_receipt ? receipt : "\"receipt\":null");
    CHECK(n > 0 && (size_t)n < out_size);
}

static void test_lease_emergency(void)
{
    const int64_t now = 1800000000;
    emergency_fixture_t fx;
    memset(&fx, 0, sizeof(fx));
    CHECK(tg_ed25519_keygen(&fx.root) == TG_OK);

    const char *servers = "[{\"server_id\":\"lic-fa\",\"priority\":10,"
                          "\"endpoints\":[\"https://a.example\"],\"delegation\":{},"
                          "\"region\":\"eu\"}]";
    build_emergency(&fx, 3, now - 60, now + 7 * 86400, servers);

    tg_license_client_t client;
    CHECK(tg_license_client_init(&client, "https://lic.example.com:8443", CERT_HEX) == TG_OK);
    CHECK(tg_license_client_set_root_pubkey(&client, fx.root.pk) == TG_OK);

    tg_license_state_t state;
    tg_license_state_clear(&state);

    char resp[4096];
    build_lease_response(resp, sizeof(resp), now, fx.emergency, true);
    CHECK(tg_license_apply_lease(&client, &state, resp, strlen(resp), now) == TG_OK);
    CHECK(state.valid);
    CHECK(strcmp(state.instance_id, INSTANCE_ID) == 0);
    CHECK(strcmp(state.status, "active") == 0);
    CHECK(state.api_id == 1234567);
    CHECK(strcmp(state.api_hash, API_HASH) == 0);
    CHECK(strcmp(state.bundle_version, "1.4.2") == 0);
    CHECK(state.bundle_size == 123);
    CHECK(state.emergency_version == 3);
    CHECK(strstr(state.emergency_json, "\"lic-fa\"") != NULL);
    CHECK(strstr(state.receipt_json, "\"seq\":42") != NULL);
    CHECK(strcmp(state.receipt_sig, "AAAA") == 0);
    CHECK(state.last_lease_at == now);
    CHECK(strcmp(client.instance_id, INSTANCE_ID) == 0);

    /* Старый список не откатывает состояние. */
    emergency_fixture_t old;
    memset(&old, 0, sizeof(old));
    old.root = fx.root;
    build_emergency(&old, 2, now - 120, now + 6 * 86400, "[]");
    char resp_old[4096];
    build_lease_response(resp_old, sizeof(resp_old), now, old.emergency, true);
    CHECK(tg_license_apply_lease(&client, &state, resp_old, strlen(resp_old), now) == TG_OK);
    CHECK(state.emergency_version == 3);
    CHECK(strstr(state.emergency_json, "\"lic-fa\"") != NULL);

    /* Новая версия с чужой подписью отвергается, состояние не меняется. */
    emergency_fixture_t bad;
    memset(&bad, 0, sizeof(bad));
    CHECK(tg_ed25519_keygen(&bad.root) == TG_OK);
    build_emergency(&bad, 4, now - 30, now + 8 * 86400, "[]");
    char resp_bad[4096];
    build_lease_response(resp_bad, sizeof(resp_bad), now, bad.emergency, true);
    CHECK(tg_license_apply_lease(&client, &state, resp_bad, strlen(resp_bad), now) == TG_ERR_SIG);
    CHECK(state.emergency_version == 3);

    /* Просроченный список отвергается. */
    emergency_fixture_t expired;
    memset(&expired, 0, sizeof(expired));
    expired.root = fx.root;
    build_emergency(&expired, 5, now - 3600, now - 60, "[]");
    char resp_exp[4096];
    build_lease_response(resp_exp, sizeof(resp_exp), now, expired.emergency, true);
    CHECK(tg_license_apply_lease(&client, &state, resp_exp, strlen(resp_exp), now) ==
          TG_ERR_EXPIRED);
    CHECK(state.emergency_version == 3);

    /* Без root-ключа список не принимается. */
    tg_license_client_t no_root;
    CHECK(tg_license_client_init(&no_root, "https://lic.example.com:8443", CERT_HEX) == TG_OK);
    tg_license_state_t fresh;
    tg_license_state_clear(&fresh);
    CHECK(tg_license_apply_lease(&no_root, &fresh, resp, strlen(resp), now) == TG_ERR_AUTH);
    CHECK(!fresh.valid);
}

static void test_transport_flows(void)
{
    const int64_t now = 1800000000;
    tg_license_client_t client;
    CHECK(tg_license_client_init(&client, "https://lic.example.com:8443", CERT_HEX) == TG_OK);

    mock_t mock;
    memset(&mock, 0, sizeof(mock));
    tg_license_client_set_transport(&client, mock_transport, &mock);

    /* Регистрация. */
    mock_set_response(&mock, "/v1/instance/register",
                      "{\"protocol_version\":1,\"request_id\":\"x\",\"ok\":true,\"payload\":{"
                      "\"instance_id\":\"11111111-1111-4111-8111-111111111111\","
                      "\"trial_ends_at\":\"2027-01-01T00:00:00Z\",\"status\":\"trial\"}}");
    tg_license_state_t state;
    tg_license_state_clear(&state);
    const char phone_hash[] = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    CHECK(tg_license_register(&client, &state, 123456789, phone_hash, now) == TG_OK);
    CHECK(strcmp(state.instance_id, INSTANCE_ID) == 0);
    CHECK(strcmp(state.status, "trial") == 0);
    CHECK(strcmp(mock.last_url, "https://lic.example.com:8443/v1/instance/register") == 0);
    CHECK(strstr(mock.last_body, "\"telegram_id\":123456789") != NULL);
    CHECK(strstr(mock.last_body, "\"protocol_version\":1") != NULL);
    CHECK(strstr(mock.last_body, "\"client_time\":") != NULL);

    /* Lease. */
    emergency_fixture_t fx;
    memset(&fx, 0, sizeof(fx));
    CHECK(tg_ed25519_keygen(&fx.root) == TG_OK);
    build_emergency(&fx, 1, now - 10, now + 86400, "[]");
    CHECK(tg_license_client_set_root_pubkey(&client, fx.root.pk) == TG_OK);
    char lease_resp[4096];
    build_lease_response(lease_resp, sizeof(lease_resp), now, fx.emergency, true);
    mock_set_response(&mock, "/v1/license/lease", lease_resp);
    CHECK(tg_license_lease(&client, &state, "stable", now) == TG_OK);
    CHECK(state.api_id == 1234567);
    CHECK(strstr(mock.last_body, "\"bundle_channel\":\"stable\"") != NULL);

    /* Heartbeat без новых полей сохраняет аренду и квитанцию. */
    mock_set_response(&mock, "/v1/license/heartbeat",
                      "{\"protocol_version\":1,\"request_id\":\"x\",\"ok\":true,\"payload\":{"
                      "\"status\":\"active\"}}");
    CHECK(tg_license_heartbeat(&client, &state, "stable", now + 60) == TG_OK);
    CHECK(state.api_id == 1234567);
    CHECK(strstr(state.receipt_json, "\"seq\":42") != NULL);
    CHECK(state.last_lease_at == now + 60);
    CHECK(strstr(mock.last_body, "\"current_bundle_version\":\"1.4.2\"") != NULL);

    /* Import отправляет cert и сохранённую квитанцию. */
    mock_set_response(&mock, "/v1/instance/import", lease_resp);
    CHECK(tg_license_import(&client, &state, now + 120) == TG_OK);
    CHECK(strstr(mock.last_body, "\"cert_sha256\":\"") != NULL);
    CHECK(strstr(mock.last_body, "\"receipt\":{\"seq\":42") != NULL);
    CHECK(strstr(mock.last_body, "\"receipt_sig\":\"AAAA\"") != NULL);

    /* Import без квитанции — состояние. */
    tg_license_state_t empty;
    tg_license_state_clear(&empty);
    CHECK(tg_license_import(&client, &empty, now) == TG_ERR_STATE);

    /* История платежей: из конверта извлекается сырой payload. */
    mock_set_response(&mock, "/v1/payments/history",
                      "{\"protocol_version\":1,\"request_id\":\"x\",\"ok\":true,\"payload\":{"
                      "\"payments\":[{\"payment_id\":\"prov-1\",\"amount\":1500}]}}");
    char history[512];
    size_t history_len = 0;
    CHECK(tg_license_payments_history(&client, &state, history, sizeof(history), &history_len,
                                      now + 180) == TG_OK);
    CHECK(strstr(history, "\"payments\":[") != NULL);
    CHECK(strstr(history, "\"payment_id\":\"prov-1\"") != NULL);
    CHECK(history_len == strlen(history));
    CHECK(strcmp(mock.last_url, "https://lic.example.com:8443/v1/payments/history") == 0);
    CHECK(strstr(mock.last_body, "\"payload\":{}") != NULL);

    /* Маленький буфер и отказ сервера. */
    char small[8];
    CHECK(tg_license_payments_history(&client, &state, small, sizeof(small), &history_len, now) ==
          TG_ERR_TOOBIG);
    mock_set_response(&mock, "/v1/payments/history",
                      "{\"protocol_version\":1,\"request_id\":\"x\",\"ok\":false,"
                      "\"error\":{\"code\":\"instance_not_found\",\"message\":\"no\"}}");
    CHECK(tg_license_payments_history(&client, &state, history, sizeof(history), &history_len,
                                      now) == TG_ERR_NOTFOUND);
    CHECK(tg_license_payments_history(NULL, &state, history, sizeof(history), &history_len, now) ==
          TG_ERR_INVAL);

    /* Коды ошибок. */
    mock_set_response(&mock, "/v1/license/heartbeat",
                      "{\"protocol_version\":1,\"request_id\":\"x\",\"ok\":false,"
                      "\"error\":{\"code\":\"rate_limited\",\"message\":\"busy\"}}");
    CHECK(tg_license_heartbeat(&client, &state, "stable", now) == TG_ERR_AGAIN);
    /* Несовместимый protocol_version и его отсутствие отклоняются. */
    mock_set_response(&mock, "/v1/license/heartbeat",
                      "{\"protocol_version\":2,\"request_id\":\"x\",\"ok\":true,\"payload\":{"
                      "\"status\":\"active\"}}");
    CHECK(tg_license_heartbeat(&client, &state, "stable", now + 150) == TG_ERR_STATE);
    mock_set_response(&mock, "/v1/license/heartbeat",
                      "{\"request_id\":\"x\",\"ok\":true,\"payload\":{\"status\":\"active\"}}");
    CHECK(tg_license_heartbeat(&client, &state, "stable", now + 150) == TG_ERR_FORMAT);

    mock_set_response(&mock, "/v1/license/heartbeat",
                      "{\"protocol_version\":1,\"request_id\":\"x\",\"ok\":false,"
                      "\"error\":{\"code\":\"license_expired\",\"message\":\"expired\"}}");
    CHECK(tg_license_heartbeat(&client, &state, "stable", now) == TG_ERR_EXPIRED);
    mock_set_response(&mock, "/v1/license/heartbeat",
                      "{\"protocol_version\":1,\"request_id\":\"x\",\"ok\":false,"
                      "\"error\":{\"code\":\"instance_banned\",\"message\":\"banned\"}}");
    CHECK(tg_license_heartbeat(&client, &state, "stable", now) == TG_ERR_AUTH);
    mock_set_response(&mock, "/v1/license/heartbeat", "not json");
    CHECK(tg_license_heartbeat(&client, &state, "stable", now) == TG_ERR_FORMAT);

    /* Без транспорта — состояние. */
    tg_license_client_t no_transport;
    CHECK(tg_license_client_init(&no_transport, "https://lic.example.com:8443", CERT_HEX) == TG_OK);
    CHECK(tg_license_lease(&no_transport, &state, "stable", now) == TG_ERR_STATE);
}

static void test_state_file(void)
{
    char dir[] = "/tmp/tgpwa-license-test-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    char path[256];
    (void)snprintf(path, sizeof(path), "%s/license_state.bin", dir);

    uint8_t key[TG_AEAD_KEY_LEN];
    CHECK(tg_random_bytes(key, sizeof(key)) == TG_OK);

    tg_license_state_t state;
    tg_license_state_clear(&state);
    (void)tg_strlcpy(state.instance_id, INSTANCE_ID, sizeof(state.instance_id));
    (void)tg_strlcpy(state.status, "active", sizeof(state.status));
    (void)tg_strlcpy(state.paid_until, "2032-01-01T00:00:00Z", sizeof(state.paid_until));
    (void)tg_strlcpy(state.trial_ends_at, "2027-01-01T00:00:00Z", sizeof(state.trial_ends_at));
    (void)tg_strlcpy(state.grace_until, "2032-01-15T00:00:00Z", sizeof(state.grace_until));
    state.api_id = 7654321;
    (void)tg_strlcpy(state.api_hash, API_HASH, sizeof(state.api_hash));
    (void)tg_strlcpy(state.bundle_version, "1.4.2", sizeof(state.bundle_version));
    (void)tg_strlcpy(state.bundle_sha256, CERT_HEX, sizeof(state.bundle_sha256));
    state.bundle_size = 4096;
    (void)tg_strlcpy(state.receipt_json,
                     "{\"seq\":42,\"instance_id\":\"11111111-1111-4111-8111-111111111111\"}",
                     sizeof(state.receipt_json));
    (void)tg_strlcpy(state.receipt_sig, "AAAA", sizeof(state.receipt_sig));
    (void)tg_strlcpy(state.emergency_json, "{\"version\":3,\"servers\":[]}",
                     sizeof(state.emergency_json));
    state.emergency_version = 3;
    (void)tg_strlcpy(state.emergency_expires_at, "2026-12-08T00:00:00Z",
                     sizeof(state.emergency_expires_at));
    state.last_lease_at = 1800000000;
    state.valid = true;

    CHECK(tg_license_state_save(path, key, &state) == TG_OK);
    struct stat sb;
    CHECK(stat(path, &sb) == 0);
    CHECK((sb.st_mode & 0777) == 0600);

    tg_license_state_t loaded;
    tg_license_state_clear(&loaded);
    CHECK(tg_license_state_load(path, key, &loaded) == TG_OK);
    CHECK(strcmp(loaded.instance_id, state.instance_id) == 0);
    CHECK(strcmp(loaded.status, state.status) == 0);
    CHECK(strcmp(loaded.paid_until, state.paid_until) == 0);
    CHECK(strcmp(loaded.grace_until, state.grace_until) == 0);
    CHECK(loaded.api_id == state.api_id);
    CHECK(strcmp(loaded.api_hash, state.api_hash) == 0);
    CHECK(strcmp(loaded.bundle_version, state.bundle_version) == 0);
    CHECK(loaded.bundle_size == state.bundle_size);
    CHECK(strcmp(loaded.receipt_json, state.receipt_json) == 0);
    CHECK(strcmp(loaded.receipt_sig, state.receipt_sig) == 0);
    CHECK(strcmp(loaded.emergency_json, state.emergency_json) == 0);
    CHECK(loaded.emergency_version == state.emergency_version);
    CHECK(strcmp(loaded.emergency_expires_at, state.emergency_expires_at) == 0);
    CHECK(loaded.last_lease_at == state.last_lease_at);
    CHECK(loaded.valid);

    /* Неверный ключ и испорченный файл. */
    uint8_t wrong[TG_AEAD_KEY_LEN];
    memset(wrong, 0x5a, sizeof(wrong));
    tg_license_state_t denied;
    tg_license_state_clear(&denied);
    CHECK(tg_license_state_load(path, wrong, &denied) != TG_OK);
    CHECK(!denied.valid);

    FILE *f = fopen(path, "r+b");
    CHECK(f != NULL);
    if (f != NULL) {
        CHECK(fseek(f, 6, SEEK_SET) == 0);
        CHECK(fputc(0x00, f) != EOF);
        CHECK(fclose(f) == 0);
    }
    CHECK(tg_license_state_load(path, key, &denied) != TG_OK);

    (void)unlink(path);
    CHECK(tg_license_state_load(path, key, &denied) == TG_ERR_IO);
    (void)rmdir(dir);
}

static void test_bundle(void)
{
    const char payload[] = "PWA bundle bytes";
    uint8_t digest[32];
    CHECK(tg_sha256(payload, strlen(payload), digest) == TG_OK);
    char hex[TG_LICENSE_SHA256_HEX_LEN];
    CHECK(tg_hex_encode(digest, sizeof(digest), hex, sizeof(hex)) == TG_OK);

    tg_license_bundle_t bundle;
    memset(&bundle, 0, sizeof(bundle));
    CHECK(tg_license_bundle_store(&bundle, (const uint8_t *)payload, strlen(payload), "1.4.2",
                                  hex) == TG_OK);
    CHECK(bundle.data != NULL);
    CHECK(bundle.len == strlen(payload));
    CHECK(strcmp(bundle.version, "1.4.2") == 0);
    CHECK(memcmp(bundle.data, payload, strlen(payload)) == 0);

    /* Повторная загрузка заменяет старый бандл. */
    CHECK(tg_license_bundle_store(&bundle, (const uint8_t *)payload, strlen(payload), "1.4.3",
                                  hex) == TG_OK);
    CHECK(strcmp(bundle.version, "1.4.3") == 0);

    char bad[TG_LICENSE_SHA256_HEX_LEN];
    memset(bad, '0', 64);
    bad[64] = '\0';
    CHECK(tg_license_bundle_store(&bundle, (const uint8_t *)payload, strlen(payload), "1.4.4",
                                  bad) == TG_ERR_SIG);
    CHECK(strcmp(bundle.version, "1.4.3") == 0);

    tg_license_bundle_clear(&bundle);
    CHECK(bundle.data == NULL);
    CHECK(bundle.len == 0);
}

static void test_invalid_inputs(void)
{
    tg_license_client_t client;
    CHECK(tg_license_client_init(&client, "ftp://lic.example.com", CERT_HEX) == TG_ERR_INVAL);
    CHECK(tg_license_client_init(&client, "https://lic.example.com/", CERT_HEX) == TG_ERR_INVAL);
    CHECK(tg_license_client_init(&client, "https://lic.example.com", "zz") == TG_ERR_INVAL);
    CHECK(tg_license_client_init(&client, NULL, CERT_HEX) == TG_ERR_INVAL);

    CHECK(tg_license_client_init(&client, "https://lic.example.com", CERT_HEX) == TG_OK);
    tg_license_state_t state;
    tg_license_state_clear(&state);
    CHECK(tg_license_lease(&client, &state, "Stable!", 0) == TG_ERR_INVAL);
    CHECK(tg_license_register(&client, &state, 0, CERT_HEX, 0) == TG_ERR_INVAL);
    CHECK(tg_license_register(&client, &state, 1, "short", 0) == TG_ERR_INVAL);
    CHECK(tg_license_import(&client, &state, 0) == TG_ERR_STATE);

    CHECK(tg_license_state_save(NULL, NULL, &state) == TG_ERR_INVAL);
    CHECK(tg_license_state_load(NULL, NULL, &state) == TG_ERR_INVAL);
    CHECK(tg_license_bundle_store(NULL, NULL, 0, NULL, NULL) == TG_ERR_INVAL);
}

int main(void)
{
    test_mode();
    test_receipt();
    test_lease_emergency();
    test_transport_flows();
    test_state_file();
    test_bundle();
    test_invalid_inputs();

    if (g_failures != 0) {
        (void)fprintf(stderr, "test_license_client: %d проверок провалено\n", g_failures);
        return 1;
    }
    (void)printf("test_license_client: ok\n");
    return 0;
}

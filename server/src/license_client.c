/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/license_client.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "tgpwa/json.h"
#include "tgpwa/log.h"
#include "tgpwa/secure.h"
#include "tgpwa/util.h"

/* ------------------------------------------------------------------------- */
/* Мелкие помощники                                                          */
/* ------------------------------------------------------------------------- */

static void copy_str(char *dst, size_t size, const char *src)
{
    if (size == 0) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    (void)tg_strlcpy(dst, src, size);
}

bool tg_license_is_hex(const char *s, size_t len)
{
    if (s == NULL || strlen(s) != len) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        const char c = s[i];
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!hex) {
            return false;
        }
    }
    return true;
}

void tg_license_format_time(int64_t unix_sec, char out[TG_LICENSE_TS_LEN])
{
    if (out == NULL) {
        return;
    }
    const time_t t = (time_t)unix_sec;
    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    if (gmtime_r(&t, &tm) == NULL ||
        strftime(out, TG_LICENSE_TS_LEN, "%Y-%m-%dT%H:%M:%SZ", &tm) == 0) {
        out[0] = '\0';
    }
}

static bool is_timestamp(const char *s)
{
    if (s == NULL || strlen(s) != 20u) {
        return false;
    }
    if (s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':' ||
        s[19] != 'Z') {
        return false;
    }
    for (size_t i = 0; i < 20u; i++) {
        if (i == 4u || i == 7u || i == 10u || i == 13u || i == 16u || i == 19u) {
            continue;
        }
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
    }
    return true;
}

static bool is_uuid(const char *s)
{
    if (s == NULL || strlen(s) != 36u) {
        return false;
    }
    for (size_t i = 0; i < 36u; i++) {
        const bool dash = (i == 8u || i == 13u || i == 18u || i == 23u);
        if (dash) {
            if (s[i] != '-') {
                return false;
            }
            continue;
        }
        const char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}

static bool is_bundle_channel(const char *s)
{
    if (s == NULL || s[0] == '\0' || strlen(s) >= TG_LICENSE_BUNDLE_VERSION_LEN) {
        return false;
    }
    for (size_t i = 0; s[i] != '\0'; i++) {
        if (s[i] < 'a' || s[i] > 'z') {
            return false;
        }
    }
    return true;
}

static tg_status_t make_request_id(char out[TG_LICENSE_UUID_LEN])
{
    uint8_t b[16];
    if (tg_random_bytes(b, sizeof(b)) != TG_OK) {
        return TG_ERR_IO;
    }
    b[6] = (uint8_t)((b[6] & 0x0fu) | 0x40u);
    b[8] = (uint8_t)((b[8] & 0x3fu) | 0x80u);
    const int n = snprintf(out, TG_LICENSE_UUID_LEN,
                           "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-"
                           "%02x%02x%02x%02x%02x%02x",
                           b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11],
                           b[12], b[13], b[14], b[15]);
    return (n == (int)TG_LICENSE_UUID_LEN - 1) ? TG_OK : TG_ERR_IO;
}

static bool json_read_str(const tg_json_value_t *obj, const char *key, char *out, size_t out_size)
{
    const tg_json_value_t *v = tg_json_get(obj, key);
    tg_str_t raw;
    if (!tg_json_string(v, &raw) || raw.len == 0 || raw.len >= out_size) {
        return false;
    }
    return tg_json_decode_string(raw, out, out_size, NULL) == TG_OK;
}

static bool json_read_u64(const tg_json_value_t *obj, const char *key, uint64_t *out)
{
    return tg_json_u64(tg_json_get(obj, key), out);
}

/* Извлекает сырой JSON-фрагмент значения ключа (объект или массив) из текста
 * ответа: подпись emergency-списка считается по байтам servers, поэтому нужен
 * именно исходный текст, а не реконструкция. */
static bool extract_member_raw(const char *json, size_t len, const char *key, char open_ch,
                               char close_ch, const char **out, size_t *out_len)
{
    const size_t klen = strlen(key);
    bool in_str = false;
    bool esc = false;
    size_t i = 0;
    while (i < len) {
        const char ch = json[i];
        if (in_str) {
            if (esc) {
                esc = false;
            } else if (ch == '\\') {
                esc = true;
            } else if (ch == '"') {
                in_str = false;
            }
            i++;
            continue;
        }
        if (ch != '"') {
            i++;
            continue;
        }
        if (i + 1u + klen < len && memcmp(json + i + 1u, key, klen) == 0 &&
            json[i + 1u + klen] == '"') {
            size_t j = i + 1u + klen + 1u;
            while (j < len &&
                   (json[j] == ' ' || json[j] == '\t' || json[j] == '\n' || json[j] == '\r')) {
                j++;
            }
            if (j < len && json[j] == ':') {
                j++;
                while (j < len &&
                       (json[j] == ' ' || json[j] == '\t' || json[j] == '\n' || json[j] == '\r')) {
                    j++;
                }
                if (j < len && json[j] == open_ch) {
                    const size_t start = j;
                    int depth = 0;
                    bool inner_str = false;
                    bool inner_esc = false;
                    for (; j < len; j++) {
                        const char c = json[j];
                        if (inner_str) {
                            if (inner_esc) {
                                inner_esc = false;
                            } else if (c == '\\') {
                                inner_esc = true;
                            } else if (c == '"') {
                                inner_str = false;
                            }
                            continue;
                        }
                        if (c == '"') {
                            inner_str = true;
                        } else if (c == open_ch) {
                            depth++;
                        } else if (c == close_ch) {
                            depth--;
                            if (depth == 0) {
                                *out = json + start;
                                *out_len = j - start + 1u;
                                return true;
                            }
                        }
                    }
                    return false;
                }
            }
        }
        in_str = true;
        i++;
    }
    return false;
}

/* ------------------------------------------------------------------------- */
/* Состояние и режим                                                         */
/* ------------------------------------------------------------------------- */

void tg_license_state_clear(tg_license_state_t *state)
{
    if (state == NULL) {
        return;
    }
    memset(state, 0, sizeof(*state));
}

const char *tg_license_mode_name(tg_license_mode_t mode)
{
    switch (mode) {
    case TG_LICENSE_MODE_ACTIVE:
        return "active";
    case TG_LICENSE_MODE_GRACE:
        return "grace";
    case TG_LICENSE_MODE_READONLY:
        return "readonly";
    default:
        return "unknown";
    }
}

tg_license_mode_t tg_license_mode(const tg_license_state_t *state, int64_t now_unix)
{
    if (state == NULL || !state->valid) {
        return TG_LICENSE_MODE_UNKNOWN;
    }
    char now_iso[TG_LICENSE_TS_LEN];
    tg_license_format_time(now_unix, now_iso);
    if (state->paid_until[0] != '\0' && strcmp(now_iso, state->paid_until) < 0) {
        return TG_LICENSE_MODE_ACTIVE;
    }
    if (state->trial_ends_at[0] != '\0' && strcmp(now_iso, state->trial_ends_at) < 0) {
        return TG_LICENSE_MODE_ACTIVE;
    }
    if (state->grace_until[0] != '\0' && strcmp(now_iso, state->grace_until) < 0) {
        return TG_LICENSE_MODE_GRACE;
    }
    return TG_LICENSE_MODE_READONLY;
}

/* ------------------------------------------------------------------------- */
/* Клиент и транспорт                                                        */
/* ------------------------------------------------------------------------- */

tg_status_t tg_license_client_init(tg_license_client_t *client, const char *base_url,
                                   const char *cert_sha256)
{
    if (client == NULL || base_url == NULL || cert_sha256 == NULL) {
        return TG_ERR_INVAL;
    }
    const size_t url_len = strlen(base_url);
    if (url_len == 0 || url_len >= TG_LICENSE_URL_MAX) {
        return TG_ERR_INVAL;
    }
    const bool https = strncmp(base_url, "https://", 8u) == 0;
    const bool http = strncmp(base_url, "http://", 7u) == 0;
    if (!https && !http) {
        return TG_ERR_INVAL;
    }
    if (base_url[url_len - 1u] == '/') {
        return TG_ERR_INVAL;
    }
    if (!tg_license_is_hex(cert_sha256, 64u)) {
        return TG_ERR_INVAL;
    }
    memset(client, 0, sizeof(*client));
    copy_str(client->base_url, sizeof(client->base_url), base_url);
    copy_str(client->cert_sha256, sizeof(client->cert_sha256), cert_sha256);
    return TG_OK;
}

void tg_license_client_set_transport(tg_license_client_t *client, tg_license_transport_fn fn,
                                     void *user)
{
    if (client == NULL) {
        return;
    }
    client->transport = fn;
    client->transport_user = user;
}

tg_status_t tg_license_client_set_root_pubkey(tg_license_client_t *client,
                                              const uint8_t pk[TG_ED25519_PK_LEN])
{
    if (client == NULL || pk == NULL) {
        return TG_ERR_INVAL;
    }
    memcpy(client->root_pubkey, pk, TG_ED25519_PK_LEN);
    client->have_root_pubkey = true;
    return TG_OK;
}

void tg_license_client_set_instance(tg_license_client_t *client, const char *instance_id)
{
    if (client == NULL) {
        return;
    }
    if (instance_id != NULL && is_uuid(instance_id)) {
        copy_str(client->instance_id, sizeof(client->instance_id), instance_id);
    }
}

void tg_license_client_set_api_mode(tg_license_client_t *client, const char *api_mode)
{
    if (client == NULL || api_mode == NULL) {
        return;
    }
    if (strcmp(api_mode, "default") == 0 || strcmp(api_mode, "custom") == 0) {
        copy_str(client->api_mode, sizeof(client->api_mode), api_mode);
    }
}

static tg_status_t map_error(const tg_json_value_t *err)
{
    char code[48];
    if (err == NULL || !json_read_str(err, "code", code, sizeof(code))) {
        return TG_ERR_IO;
    }
    if (strcmp(code, "license_expired") == 0 || strcmp(code, "trial_expired") == 0) {
        return TG_ERR_EXPIRED;
    }
    if (strcmp(code, "unauthorized") == 0 || strcmp(code, "cert_mismatch") == 0 ||
        strcmp(code, "instance_banned") == 0) {
        return TG_ERR_AUTH;
    }
    if (strcmp(code, "instance_not_found") == 0 || strcmp(code, "bundle_not_found") == 0) {
        return TG_ERR_NOTFOUND;
    }
    if (strcmp(code, "stale_receipt") == 0 || strcmp(code, "bundle_revoked") == 0 ||
        strcmp(code, "version_too_old") == 0) {
        return TG_ERR_STATE;
    }
    if (strcmp(code, "clock_skew") == 0 || strcmp(code, "rate_limited") == 0 ||
        strcmp(code, "db_unavailable") == 0) {
        return TG_ERR_AGAIN;
    }
    if (strcmp(code, "bad_request") == 0) {
        return TG_ERR_FORMAT;
    }
    return TG_ERR_IO;
}

static tg_status_t parse_envelope(const char *resp, size_t len, tg_json_doc_t *doc,
                                  const tg_json_value_t **payload)
{
    tg_json_value_t *root = NULL;
    if (tg_json_parse(doc, resp, len, &root) != TG_OK || root == NULL) {
        return TG_ERR_FORMAT;
    }
    uint64_t version = 0;
    if (!tg_json_u64(tg_json_get(root, "protocol_version"), &version)) {
        return TG_ERR_FORMAT;
    }
    if (version != 1u) {
        TG_LOG_WARN("license: сервер ответил protocol_version=%llu, ожидается 1",
                    (unsigned long long)version);
        return TG_ERR_STATE;
    }
    bool ok = false;
    if (!tg_json_bool_value(tg_json_get(root, "ok"), &ok)) {
        return TG_ERR_FORMAT;
    }
    if (!ok) {
        return map_error(tg_json_get(root, "error"));
    }
    const tg_json_value_t *p = tg_json_get(root, "payload");
    if (p == NULL || p->type != TG_JSON_OBJECT) {
        return TG_ERR_FORMAT;
    }
    *payload = p;
    return TG_OK;
}

static tg_status_t build_envelope(const tg_license_client_t *client, const char *request_id,
                                  int64_t now_unix, const char *payload, char *out, size_t out_size)
{
    char when[TG_LICENSE_TS_LEN];
    tg_license_format_time(now_unix, when);
    const int n = snprintf(out, out_size,
                           "{\"protocol_version\":1,\"request_id\":\"%s\","
                           "\"instance_id\":\"%s\",\"client_time\":\"%s\",\"payload\":%s}",
                           request_id, client->instance_id, when, payload);
    if (n < 0 || (size_t)n >= out_size) {
        return TG_ERR_TOOBIG;
    }
    return TG_OK;
}

static tg_status_t post_json(tg_license_client_t *client, const char *path, const char *envelope,
                             char *resp, size_t resp_size, size_t *resp_len)
{
    if (client->transport == NULL) {
        return TG_ERR_STATE;
    }
    char url[TG_LICENSE_URL_MAX + 64u];
    const int n = snprintf(url, sizeof(url), "%s%s", client->base_url, path);
    if (n < 0 || (size_t)n >= sizeof(url)) {
        return TG_ERR_TOOBIG;
    }
    return client->transport(client->transport_user, "POST", url, "application/json",
                             (const uint8_t *)envelope, strlen(envelope), resp, resp_size,
                             resp_len);
}

/* ------------------------------------------------------------------------- */
/* Проверка подписей                                                         */
/* ------------------------------------------------------------------------- */

static tg_status_t verify_emergency(const uint8_t pk[TG_ED25519_PK_LEN], const tg_json_value_t *obj,
                                    const char *raw, size_t raw_len, uint64_t *out_version,
                                    char out_expires[TG_LICENSE_TS_LEN])
{
    uint64_t version = 0;
    char issued[TG_LICENSE_TS_LEN];
    char expires[TG_LICENSE_TS_LEN];
    char sig_b64[TG_LICENSE_RECEIPT_SIG_MAX];
    if (!json_read_u64(obj, "version", &version) || version == 0) {
        return TG_ERR_FORMAT;
    }
    if (!json_read_str(obj, "issued_at", issued, sizeof(issued)) || !is_timestamp(issued) ||
        !json_read_str(obj, "expires_at", expires, sizeof(expires)) || !is_timestamp(expires) ||
        !json_read_str(obj, "sig", sig_b64, sizeof(sig_b64))) {
        return TG_ERR_FORMAT;
    }

    const char *servers = NULL;
    size_t servers_len = 0;
    if (!extract_member_raw(raw, raw_len, "servers", '[', ']', &servers, &servers_len)) {
        return TG_ERR_FORMAT;
    }

    char text[TG_LICENSE_EMERGENCY_JSON_MAX + 128u];
    const int n = snprintf(text, sizeof(text), "tgpwa-emergency-list-v1\n%llu\n%s\n%s\n%.*s",
                           (unsigned long long)version, issued, expires, (int)servers_len, servers);
    if (n < 0 || (size_t)n >= sizeof(text)) {
        return TG_ERR_TOOBIG;
    }

    uint8_t sig[TG_ED25519_SIG_LEN];
    size_t sig_len = 0;
    if (tg_base64_decode(tg_str(sig_b64), sig, sizeof(sig), &sig_len) != TG_OK ||
        sig_len != TG_ED25519_SIG_LEN) {
        return TG_ERR_FORMAT;
    }
    if (!tg_ed25519_verify(pk, text, (size_t)n, sig)) {
        return TG_ERR_SIG;
    }
    *out_version = version;
    copy_str(out_expires, TG_LICENSE_TS_LEN, expires);
    return TG_OK;
}

tg_status_t tg_license_verify_receipt(const uint8_t server_pubkey[TG_ED25519_PK_LEN],
                                      const char *receipt_json, const char *receipt_sig_b64)
{
    if (server_pubkey == NULL || receipt_json == NULL || receipt_sig_b64 == NULL) {
        return TG_ERR_INVAL;
    }
    tg_json_doc_t doc;
    tg_json_value_t *root = NULL;
    if (tg_json_parse(&doc, receipt_json, strlen(receipt_json), &root) != TG_OK || root == NULL ||
        root->type != TG_JSON_OBJECT) {
        return TG_ERR_FORMAT;
    }
    uint64_t seq = 0;
    uint64_t telegram_id = 0;
    char instance_id[TG_LICENSE_UUID_LEN];
    char paid_until[TG_LICENSE_TS_LEN];
    char trial_ends_at[TG_LICENSE_TS_LEN];
    char issued_at[TG_LICENSE_TS_LEN];
    char server_id[64];
    if (!json_read_u64(root, "seq", &seq) || seq == 0 ||
        !json_read_str(root, "instance_id", instance_id, sizeof(instance_id)) ||
        !is_uuid(instance_id) || !json_read_u64(root, "telegram_id", &telegram_id) ||
        !json_read_str(root, "paid_until", paid_until, sizeof(paid_until)) ||
        !is_timestamp(paid_until) ||
        !json_read_str(root, "trial_ends_at", trial_ends_at, sizeof(trial_ends_at)) ||
        !is_timestamp(trial_ends_at) ||
        !json_read_str(root, "issued_at", issued_at, sizeof(issued_at)) ||
        !is_timestamp(issued_at) ||
        !json_read_str(root, "server_id", server_id, sizeof(server_id))) {
        return TG_ERR_FORMAT;
    }

    char text[512];
    const int n = snprintf(text, sizeof(text), "%s\n%llu\n%s\n%llu\n%s\n%s\n%s", server_id,
                           (unsigned long long)seq, instance_id, (unsigned long long)telegram_id,
                           paid_until, trial_ends_at, issued_at);
    if (n < 0 || (size_t)n >= sizeof(text)) {
        return TG_ERR_TOOBIG;
    }

    uint8_t sig[TG_ED25519_SIG_LEN];
    size_t sig_len = 0;
    if (tg_base64_decode(tg_str(receipt_sig_b64), sig, sizeof(sig), &sig_len) != TG_OK ||
        sig_len != TG_ED25519_SIG_LEN) {
        return TG_ERR_FORMAT;
    }
    return tg_ed25519_verify(server_pubkey, text, (size_t)n, sig) ? TG_OK : TG_ERR_SIG;
}

/* ------------------------------------------------------------------------- */
/* Разбор payload                                                            */
/* ------------------------------------------------------------------------- */

static tg_status_t apply_emergency(tg_license_client_t *client, tg_license_state_t *state,
                                   const tg_json_value_t *payload, const char *raw, size_t raw_len,
                                   int64_t now_unix)
{
    const tg_json_value_t *obj = tg_json_get(payload, "emergency_list");
    if (obj == NULL || tg_json_is_null(obj)) {
        return TG_OK;
    }
    if (obj->type != TG_JSON_OBJECT) {
        return TG_ERR_FORMAT;
    }
    uint64_t version = 0;
    if (!json_read_u64(obj, "version", &version) || version == 0) {
        return TG_ERR_FORMAT;
    }
    /* Anti-rollback: старый список не применяется и не считается ошибкой. */
    if (version <= state->emergency_version) {
        return TG_OK;
    }
    if (!client->have_root_pubkey) {
        TG_LOG_WARN("license: emergency_list v%llu без root-ключа не принимается",
                    (unsigned long long)version);
        return TG_ERR_AUTH;
    }

    const char *list_raw = NULL;
    size_t list_len = 0;
    if (!extract_member_raw(raw, raw_len, "emergency_list", '{', '}', &list_raw, &list_len)) {
        return TG_ERR_FORMAT;
    }

    uint64_t verified_version = 0;
    char expires[TG_LICENSE_TS_LEN];
    const tg_status_t st =
        verify_emergency(client->root_pubkey, obj, list_raw, list_len, &verified_version, expires);
    if (st != TG_OK) {
        return st;
    }
    if (verified_version != version) {
        return TG_ERR_FORMAT;
    }

    char now_iso[TG_LICENSE_TS_LEN];
    tg_license_format_time(now_unix, now_iso);
    if (strcmp(expires, now_iso) <= 0) {
        return TG_ERR_EXPIRED;
    }
    if (list_len >= sizeof(state->emergency_json)) {
        return TG_ERR_TOOBIG;
    }
    memcpy(state->emergency_json, list_raw, list_len);
    state->emergency_json[list_len] = '\0';
    state->emergency_version = version;
    copy_str(state->emergency_expires_at, sizeof(state->emergency_expires_at), expires);
    return TG_OK;
}

static tg_status_t apply_payload(tg_license_client_t *client, tg_license_state_t *state,
                                 const tg_json_value_t *payload, bool require_full, const char *raw,
                                 size_t raw_len, int64_t now_unix)
{
    tg_license_state_t next = *state;
    char tmp[TG_LICENSE_TS_LEN];
    char iid[TG_LICENSE_UUID_LEN];
    char status[TG_LICENSE_STATUS_LEN];

    if (json_read_str(payload, "instance_id", iid, sizeof(iid))) {
        if (!is_uuid(iid)) {
            return TG_ERR_FORMAT;
        }
        copy_str(next.instance_id, sizeof(next.instance_id), iid);
    } else if (require_full) {
        return TG_ERR_FORMAT;
    }

    if (json_read_str(payload, "status", status, sizeof(status))) {
        copy_str(next.status, sizeof(next.status), status);
    } else if (require_full) {
        return TG_ERR_FORMAT;
    }

    char api_mode[TG_LICENSE_API_MODE_LEN];
    if (json_read_str(payload, "api_mode", api_mode, sizeof(api_mode))) {
        if (strcmp(api_mode, "default") != 0 && strcmp(api_mode, "custom") != 0) {
            return TG_ERR_FORMAT;
        }
        copy_str(next.api_mode, sizeof(next.api_mode), api_mode);
    }

    if (json_read_str(payload, "trial_ends_at", tmp, sizeof(tmp))) {
        if (!is_timestamp(tmp)) {
            return TG_ERR_FORMAT;
        }
        copy_str(next.trial_ends_at, sizeof(next.trial_ends_at), tmp);
    }
    if (json_read_str(payload, "paid_until", tmp, sizeof(tmp))) {
        if (!is_timestamp(tmp)) {
            return TG_ERR_FORMAT;
        }
        copy_str(next.paid_until, sizeof(next.paid_until), tmp);
    }
    if (json_read_str(payload, "grace_until", tmp, sizeof(tmp))) {
        if (!is_timestamp(tmp)) {
            return TG_ERR_FORMAT;
        }
        copy_str(next.grace_until, sizeof(next.grace_until), tmp);
    }

    /* В custom-режиме ключи проекта не применяются: даже если сервер прислал
     * их по ошибке, локальные ключи пользователя не перезаписываются. */
    const tg_json_value_t *api = tg_json_get(payload, "api");
    if (strcmp(next.api_mode, "custom") != 0 && api != NULL && api->type == TG_JSON_OBJECT) {
        uint64_t api_id = 0;
        char api_hash[TG_LICENSE_API_HASH_LEN];
        if (!json_read_u64(api, "api_id", &api_id) || api_id == 0) {
            return TG_ERR_FORMAT;
        }
        if (!json_read_str(api, "api_hash", api_hash, sizeof(api_hash)) ||
            !tg_license_is_hex(api_hash, 32u)) {
            return TG_ERR_FORMAT;
        }
        next.api_id = (int64_t)api_id;
        copy_str(next.api_hash, sizeof(next.api_hash), api_hash);
    }

    const tg_json_value_t *bundle = tg_json_get(payload, "bundle");
    if (bundle != NULL && bundle->type == TG_JSON_OBJECT) {
        char version[TG_LICENSE_BUNDLE_VERSION_LEN];
        char sha256_hex[TG_LICENSE_SHA256_HEX_LEN];
        uint64_t size = 0;
        if (!json_read_str(bundle, "version", version, sizeof(version)) ||
            !json_read_str(bundle, "sha256", sha256_hex, sizeof(sha256_hex)) ||
            !tg_license_is_hex(sha256_hex, 64u) || !json_read_u64(bundle, "size", &size)) {
            return TG_ERR_FORMAT;
        }
        copy_str(next.bundle_version, sizeof(next.bundle_version), version);
        copy_str(next.bundle_sha256, sizeof(next.bundle_sha256), sha256_hex);
        next.bundle_size = size;
    }

    const char *receipt = NULL;
    size_t receipt_len = 0;
    if (extract_member_raw(raw, raw_len, "receipt", '{', '}', &receipt, &receipt_len)) {
        if (receipt_len >= sizeof(next.receipt_json)) {
            return TG_ERR_TOOBIG;
        }
        char sig[TG_LICENSE_RECEIPT_SIG_MAX];
        if (!json_read_str(payload, "receipt_sig", sig, sizeof(sig))) {
            return TG_ERR_FORMAT;
        }
        memcpy(next.receipt_json, receipt, receipt_len);
        next.receipt_json[receipt_len] = '\0';
        copy_str(next.receipt_sig, sizeof(next.receipt_sig), sig);
    }

    const tg_status_t est = apply_emergency(client, &next, payload, raw, raw_len, now_unix);
    if (est != TG_OK) {
        return est;
    }

    next.last_lease_at = now_unix;
    next.valid = true;
    *state = next;
    if (next.instance_id[0] != '\0') {
        copy_str(client->instance_id, sizeof(client->instance_id), next.instance_id);
    }
    return TG_OK;
}

tg_status_t tg_license_apply_lease(tg_license_client_t *client, tg_license_state_t *state,
                                   const char *json, size_t len, int64_t now_unix)
{
    if (client == NULL || state == NULL || json == NULL) {
        return TG_ERR_INVAL;
    }
    tg_json_doc_t doc;
    const tg_json_value_t *payload = NULL;
    const tg_status_t st = parse_envelope(json, len, &doc, &payload);
    if (st != TG_OK) {
        return st;
    }
    return apply_payload(client, state, payload, false, json, len, now_unix);
}

/* ------------------------------------------------------------------------- */
/* Запросы                                                                   */
/* ------------------------------------------------------------------------- */

tg_status_t tg_license_register(tg_license_client_t *client, tg_license_state_t *state,
                                uint64_t telegram_id, const char *phone_hash, int64_t now_unix)
{
    if (client == NULL || state == NULL || telegram_id == 0 || phone_hash == NULL ||
        !tg_license_is_hex(phone_hash, 64u)) {
        return TG_ERR_INVAL;
    }
    char request_id[TG_LICENSE_UUID_LEN];
    tg_status_t st = make_request_id(request_id);
    if (st != TG_OK) {
        return st;
    }
    char payload[320];
    int n;
    if (client->api_mode[0] != '\0') {
        n = snprintf(payload, sizeof(payload),
                     "{\"telegram_id\":%llu,\"phone_hash\":\"%s\",\"api_mode\":\"%s\"}",
                     (unsigned long long)telegram_id, phone_hash, client->api_mode);
    } else {
        n = snprintf(payload, sizeof(payload), "{\"telegram_id\":%llu,\"phone_hash\":\"%s\"}",
                     (unsigned long long)telegram_id, phone_hash);
    }
    if (n < 0 || (size_t)n >= sizeof(payload)) {
        return TG_ERR_TOOBIG;
    }
    char envelope[512];
    st = build_envelope(client, request_id, now_unix, payload, envelope, sizeof(envelope));
    if (st != TG_OK) {
        return st;
    }

    char resp[TG_LICENSE_RESPONSE_MAX];
    size_t resp_len = 0;
    st = post_json(client, "/v1/instance/register", envelope, resp, sizeof(resp), &resp_len);
    if (st != TG_OK) {
        return st;
    }
    tg_json_doc_t doc;
    const tg_json_value_t *reply = NULL;
    st = parse_envelope(resp, resp_len, &doc, &reply);
    if (st != TG_OK) {
        return st;
    }
    return apply_payload(client, state, reply, true, resp, resp_len, now_unix);
}

static tg_status_t lease_like(tg_license_client_t *client, tg_license_state_t *state,
                              const char *path, const char *payload, int64_t now_unix)
{
    char request_id[TG_LICENSE_UUID_LEN];
    tg_status_t st = make_request_id(request_id);
    if (st != TG_OK) {
        return st;
    }
    char envelope[1024];
    st = build_envelope(client, request_id, now_unix, payload, envelope, sizeof(envelope));
    if (st != TG_OK) {
        return st;
    }
    char resp[TG_LICENSE_RESPONSE_MAX];
    size_t resp_len = 0;
    st = post_json(client, path, envelope, resp, sizeof(resp), &resp_len);
    if (st != TG_OK) {
        return st;
    }
    tg_json_doc_t doc;
    const tg_json_value_t *reply = NULL;
    st = parse_envelope(resp, resp_len, &doc, &reply);
    if (st != TG_OK) {
        return st;
    }
    const bool full =
        (strcmp(path, "/v1/license/lease") == 0) || (strcmp(path, "/v1/instance/import") == 0);
    return apply_payload(client, state, reply, full, resp, resp_len, now_unix);
}

tg_status_t tg_license_lease(tg_license_client_t *client, tg_license_state_t *state,
                             const char *bundle_channel, int64_t now_unix)
{
    if (client == NULL || state == NULL || !is_bundle_channel(bundle_channel)) {
        return TG_ERR_INVAL;
    }
    char payload[128];
    const int n = snprintf(payload, sizeof(payload), "{\"bundle_channel\":\"%s\"}", bundle_channel);
    if (n < 0 || (size_t)n >= sizeof(payload)) {
        return TG_ERR_TOOBIG;
    }
    return lease_like(client, state, "/v1/license/lease", payload, now_unix);
}

tg_status_t tg_license_heartbeat(tg_license_client_t *client, tg_license_state_t *state,
                                 const char *bundle_channel, int64_t now_unix)
{
    if (client == NULL || state == NULL || !is_bundle_channel(bundle_channel)) {
        return TG_ERR_INVAL;
    }
    char payload[256];
    if (state->bundle_version[0] != '\0') {
        const int n = snprintf(payload, sizeof(payload),
                               "{\"bundle_channel\":\"%s\",\"current_bundle_version\":\"%s\","
                               "\"status\":\"running\"}",
                               bundle_channel, state->bundle_version);
        if (n < 0 || (size_t)n >= sizeof(payload)) {
            return TG_ERR_TOOBIG;
        }
    } else {
        const int n =
            snprintf(payload, sizeof(payload), "{\"bundle_channel\":\"%s\",\"status\":\"running\"}",
                     bundle_channel);
        if (n < 0 || (size_t)n >= sizeof(payload)) {
            return TG_ERR_TOOBIG;
        }
    }
    return lease_like(client, state, "/v1/license/heartbeat", payload, now_unix);
}

tg_status_t tg_license_payments_history(tg_license_client_t *client,
                                        const tg_license_state_t *state, char *out, size_t out_size,
                                        size_t *out_len, int64_t now_unix)
{
    if (client == NULL || state == NULL || out == NULL || out_size == 0 || out_len == NULL) {
        return TG_ERR_INVAL;
    }
    out[0] = '\0';
    *out_len = 0;

    char request_id[TG_LICENSE_UUID_LEN];
    tg_status_t st = make_request_id(request_id);
    if (st != TG_OK) {
        return st;
    }
    char envelope[256];
    st = build_envelope(client, request_id, now_unix, "{}", envelope, sizeof(envelope));
    if (st != TG_OK) {
        return st;
    }
    char resp[TG_LICENSE_RESPONSE_MAX];
    size_t resp_len = 0;
    st = post_json(client, "/v1/payments/history", envelope, resp, sizeof(resp), &resp_len);
    if (st != TG_OK) {
        return st;
    }

    tg_json_doc_t doc;
    const tg_json_value_t *reply = NULL;
    st = parse_envelope(resp, resp_len, &doc, &reply);
    if (st != TG_OK) {
        return st;
    }
    TG_UNUSED(reply);

    const char *payload = NULL;
    size_t payload_len = 0;
    if (!extract_member_raw(resp, resp_len, "payload", '{', '}', &payload, &payload_len)) {
        return TG_ERR_FORMAT;
    }
    if (payload_len + 1u > out_size) {
        return TG_ERR_TOOBIG;
    }
    memcpy(out, payload, payload_len);
    out[payload_len] = '\0';
    *out_len = payload_len;
    return TG_OK;
}

tg_status_t tg_license_import(tg_license_client_t *client, tg_license_state_t *state,
                              int64_t now_unix)
{
    if (client == NULL || state == NULL) {
        return TG_ERR_INVAL;
    }
    if (state->receipt_json[0] == '\0' || state->receipt_sig[0] == '\0') {
        return TG_ERR_STATE;
    }
    char payload[1024];
    const char *mode = (state->api_mode[0] != '\0') ? state->api_mode : "default";
    const int n = snprintf(payload, sizeof(payload),
                           "{\"cert_sha256\":\"%s\",\"receipt\":%s,\"receipt_sig\":\"%s\","
                           "\"api_mode\":\"%s\"}",
                           client->cert_sha256, state->receipt_json, state->receipt_sig, mode);
    if (n < 0 || (size_t)n >= sizeof(payload)) {
        return TG_ERR_TOOBIG;
    }
    return lease_like(client, state, "/v1/instance/import", payload, now_unix);
}

/* ------------------------------------------------------------------------- */
/* Шифрованное состояние                                                     */
/* ------------------------------------------------------------------------- */

static tg_status_t b64_encode_str(const char *in, char *out, size_t out_size)
{
    if (in == NULL || in[0] == '\0') {
        if (out_size < 1u) {
            return TG_ERR_TOOBIG;
        }
        out[0] = '\0';
        return TG_OK;
    }
    return tg_base64_encode((const uint8_t *)in, strlen(in), out, out_size);
}

static tg_status_t b64_decode_str(const char *in, char *out, size_t out_size)
{
    if (in == NULL || in[0] == '\0') {
        if (out_size < 1u) {
            return TG_ERR_TOOBIG;
        }
        out[0] = '\0';
        return TG_OK;
    }
    size_t len = 0;
    const tg_status_t st = tg_base64_decode(tg_str(in), (uint8_t *)out, out_size - 1u, &len);
    if (st != TG_OK) {
        return st;
    }
    out[len] = '\0';
    return TG_OK;
}

static tg_status_t state_serialize(const tg_license_state_t *state, char *out, size_t out_size)
{
    char receipt_b64[((TG_LICENSE_RECEIPT_JSON_MAX + 2u) / 3u) * 4u + 1u];
    char emergency_b64[((TG_LICENSE_EMERGENCY_JSON_MAX + 2u) / 3u) * 4u + 1u];
    tg_status_t st = b64_encode_str(state->receipt_json, receipt_b64, sizeof(receipt_b64));
    if (st != TG_OK) {
        return st;
    }
    st = b64_encode_str(state->emergency_json, emergency_b64, sizeof(emergency_b64));
    if (st != TG_OK) {
        return st;
    }
    const int n = snprintf(out, out_size,
                           "tgpwa-license-state-v1\n"
                           "instance_id=%s\n"
                           "status=%s\n"
                           "api_mode=%s\n"
                           "trial_ends_at=%s\n"
                           "paid_until=%s\n"
                           "grace_until=%s\n"
                           "api_id=%lld\n"
                           "api_hash=%s\n"
                           "bundle_version=%s\n"
                           "bundle_sha256=%s\n"
                           "bundle_size=%llu\n"
                           "last_lease_at=%lld\n"
                           "receipt=%s\n"
                           "receipt_sig=%s\n"
                           "emergency=%s\n"
                           "emergency_version=%llu\n"
                           "emergency_expires_at=%s\n"
                           "valid=%d\n",
                           state->instance_id, state->status, state->api_mode, state->trial_ends_at,
                           state->paid_until, state->grace_until, (long long)state->api_id,
                           state->api_hash, state->bundle_version, state->bundle_sha256,
                           (unsigned long long)state->bundle_size, (long long)state->last_lease_at,
                           receipt_b64, state->receipt_sig, emergency_b64,
                           (unsigned long long)state->emergency_version,
                           state->emergency_expires_at, state->valid ? 1 : 0);
    if (n < 0 || (size_t)n >= out_size) {
        return TG_ERR_TOOBIG;
    }
    return TG_OK;
}

static bool find_value(const char *text, const char *key, char *out, size_t out_size)
{
    const size_t klen = strlen(key);
    const char *p = text;
    while (p != NULL && *p != '\0') {
        if (strncmp(p, key, klen) == 0 && p[klen] == '=') {
            const char *v = p + klen + 1u;
            const char *end = strchr(v, '\n');
            const size_t len = (end != NULL) ? (size_t)(end - v) : strlen(v);
            if (len >= out_size) {
                return false;
            }
            memcpy(out, v, len);
            out[len] = '\0';
            return true;
        }
        p = strchr(p, '\n');
        if (p != NULL) {
            p++;
        }
    }
    return false;
}

static tg_status_t state_parse(const char *text, tg_license_state_t *state)
{
    const char prefix[] = "tgpwa-license-state-v1\n";
    if (strncmp(text, prefix, sizeof(prefix) - 1u) != 0) {
        return TG_ERR_FORMAT;
    }
    tg_license_state_t next;
    memset(&next, 0, sizeof(next));
    char buf[((TG_LICENSE_EMERGENCY_JSON_MAX + 2u) / 3u) * 4u + 1u];

    if (!find_value(text, "instance_id", next.instance_id, sizeof(next.instance_id))) {
        return TG_ERR_FORMAT;
    }
    (void)find_value(text, "status", next.status, sizeof(next.status));
    (void)find_value(text, "api_mode", next.api_mode, sizeof(next.api_mode));
    if (next.api_mode[0] != '\0' && strcmp(next.api_mode, "default") != 0 &&
        strcmp(next.api_mode, "custom") != 0) {
        return TG_ERR_FORMAT;
    }
    (void)find_value(text, "trial_ends_at", next.trial_ends_at, sizeof(next.trial_ends_at));
    (void)find_value(text, "paid_until", next.paid_until, sizeof(next.paid_until));
    (void)find_value(text, "grace_until", next.grace_until, sizeof(next.grace_until));

    if (find_value(text, "api_id", buf, sizeof(buf))) {
        next.api_id = strtoll(buf, NULL, 10);
    }
    (void)find_value(text, "api_hash", next.api_hash, sizeof(next.api_hash));
    (void)find_value(text, "bundle_version", next.bundle_version, sizeof(next.bundle_version));
    (void)find_value(text, "bundle_sha256", next.bundle_sha256, sizeof(next.bundle_sha256));
    if (find_value(text, "bundle_size", buf, sizeof(buf))) {
        next.bundle_size = strtoull(buf, NULL, 10);
    }
    if (find_value(text, "last_lease_at", buf, sizeof(buf))) {
        next.last_lease_at = strtoll(buf, NULL, 10);
    }

    if (find_value(text, "receipt", buf, sizeof(buf))) {
        if (b64_decode_str(buf, next.receipt_json, sizeof(next.receipt_json)) != TG_OK) {
            return TG_ERR_FORMAT;
        }
    }
    (void)find_value(text, "receipt_sig", next.receipt_sig, sizeof(next.receipt_sig));
    if (find_value(text, "emergency", buf, sizeof(buf))) {
        if (b64_decode_str(buf, next.emergency_json, sizeof(next.emergency_json)) != TG_OK) {
            return TG_ERR_FORMAT;
        }
    }
    if (find_value(text, "emergency_version", buf, sizeof(buf))) {
        next.emergency_version = strtoull(buf, NULL, 10);
    }
    (void)find_value(text, "emergency_expires_at", next.emergency_expires_at,
                     sizeof(next.emergency_expires_at));
    if (find_value(text, "valid", buf, sizeof(buf))) {
        next.valid = (buf[0] == '1');
    }
    if (!is_uuid(next.instance_id)) {
        return TG_ERR_FORMAT;
    }
    *state = next;
    return TG_OK;
}

static tg_status_t write_atomic(const char *path, const uint8_t *data, size_t len)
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

tg_status_t tg_license_state_save(const char *path, const uint8_t key[TG_AEAD_KEY_LEN],
                                  const tg_license_state_t *state)
{
    if (path == NULL || key == NULL || state == NULL || path[0] == '\0') {
        return TG_ERR_INVAL;
    }
    char plain[TG_LICENSE_STATE_MAX];
    tg_status_t st = state_serialize(state, plain, sizeof(plain));
    if (st != TG_OK) {
        return st;
    }

    uint8_t file[TG_LICENSE_STATE_MAGIC_LEN + TG_AEAD_NONCE_LEN + TG_LICENSE_STATE_MAX +
                 TG_AEAD_TAG_LEN];
    memcpy(file, TG_LICENSE_STATE_MAGIC, TG_LICENSE_STATE_MAGIC_LEN);
    uint8_t *nonce = file + TG_LICENSE_STATE_MAGIC_LEN;
    uint8_t *ct = nonce + TG_AEAD_NONCE_LEN;
    st = tg_random_bytes(nonce, TG_AEAD_NONCE_LEN);
    if (st != TG_OK) {
        tg_secure_zero(plain, sizeof(plain));
        return st;
    }
    size_t ct_len = 0;
    st = tg_aead_seal(key, nonce, TG_LICENSE_STATE_AAD, strlen(TG_LICENSE_STATE_AAD), plain,
                      strlen(plain), ct, sizeof(file) - (size_t)(ct - file), &ct_len);
    tg_secure_zero(plain, sizeof(plain));
    if (st != TG_OK) {
        return st;
    }
    return write_atomic(path, file, (size_t)(ct - file) + ct_len);
}

tg_status_t tg_license_state_load(const char *path, const uint8_t key[TG_AEAD_KEY_LEN],
                                  tg_license_state_t *state)
{
    if (path == NULL || key == NULL || state == NULL || path[0] == '\0') {
        return TG_ERR_INVAL;
    }
    const int fd = open(path, O_RDONLY);
    if (fd < 0) {
        return TG_ERR_IO;
    }
    struct stat sb;
    if (fstat(fd, &sb) != 0 || sb.st_size <= 0 ||
        (size_t)sb.st_size > TG_LICENSE_STATE_MAGIC_LEN + TG_AEAD_NONCE_LEN + TG_LICENSE_STATE_MAX +
                                 TG_AEAD_TAG_LEN) {
        (void)close(fd);
        return TG_ERR_FORMAT;
    }
    uint8_t file[TG_LICENSE_STATE_MAGIC_LEN + TG_AEAD_NONCE_LEN + TG_LICENSE_STATE_MAX +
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

    if (memcmp(file, TG_LICENSE_STATE_MAGIC, TG_LICENSE_STATE_MAGIC_LEN) != 0) {
        return TG_ERR_FORMAT;
    }
    const uint8_t *nonce = file + TG_LICENSE_STATE_MAGIC_LEN;
    const uint8_t *ct = nonce + TG_AEAD_NONCE_LEN;
    const size_t ct_len = want - TG_LICENSE_STATE_MAGIC_LEN - TG_AEAD_NONCE_LEN;
    if (ct_len <= TG_AEAD_TAG_LEN) {
        return TG_ERR_FORMAT;
    }
    char plain[TG_LICENSE_STATE_MAX];
    size_t plain_len = 0;
    const tg_status_t st =
        tg_aead_open(key, nonce, TG_LICENSE_STATE_AAD, strlen(TG_LICENSE_STATE_AAD), ct, ct_len,
                     (uint8_t *)plain, sizeof(plain) - 1u, &plain_len);
    if (st != TG_OK) {
        return st;
    }
    plain[plain_len] = '\0';
    const tg_status_t parsed = state_parse(plain, state);
    tg_secure_zero(plain, sizeof(plain));
    return parsed;
}

/* ------------------------------------------------------------------------- */
/* Бандл PWA в RAM                                                           */
/* ------------------------------------------------------------------------- */

tg_status_t tg_license_bundle_store(tg_license_bundle_t *bundle, const uint8_t *data, size_t len,
                                    const char *version, const char *sha256_hex)
{
    if (bundle == NULL || data == NULL || len == 0 || version == NULL || version[0] == '\0' ||
        !tg_license_is_hex(sha256_hex, 64u)) {
        return TG_ERR_INVAL;
    }
    uint8_t digest[32];
    tg_status_t st = tg_sha256(data, len, digest);
    if (st != TG_OK) {
        return st;
    }
    char actual[TG_LICENSE_SHA256_HEX_LEN];
    st = tg_hex_encode(digest, sizeof(digest), actual, sizeof(actual));
    if (st != TG_OK) {
        return st;
    }
    if (!tg_constant_time_eq(actual, sha256_hex, 64u)) {
        return TG_ERR_SIG;
    }
    uint8_t *copy = tg_secure_alloc(len);
    if (copy == NULL) {
        return TG_ERR_NOMEM;
    }
    memcpy(copy, data, len);
    tg_license_bundle_clear(bundle);
    bundle->data = copy;
    bundle->len = len;
    copy_str(bundle->version, sizeof(bundle->version), version);
    return TG_OK;
}

void tg_license_bundle_clear(tg_license_bundle_t *bundle)
{
    if (bundle == NULL) {
        return;
    }
    if (bundle->data != NULL && bundle->len > 0) {
        tg_secure_free(bundle->data, bundle->len);
    }
    memset(bundle, 0, sizeof(*bundle));
}

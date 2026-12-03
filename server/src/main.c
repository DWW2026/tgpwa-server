/* SPDX-License-Identifier: AGPL-3.0-only */
#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "tgpwa/api_credentials.h"
#include "tgpwa/auth.h"
#include "tgpwa/common.h"
#include "tgpwa/config.h"
#include "tgpwa/httpd.h"
#include "tgpwa/license_client.h"
#include "tgpwa/license_transport.h"
#include "tgpwa/log.h"
#include "tgpwa/secure.h"
#include "tgpwa/session.h"
#include "tgpwa/tdlib_dl.h"
#include "tgpwa/tdlib_router.h"
#include "tgpwa/tdlib_worker.h"
#include "tgpwa/util.h"

#define TGPWA_DEFAULT_CONFIG "/etc/tgpwa/server.conf"

static volatile sig_atomic_t g_stop;

/* Контекст истории платежей: клиент лицензий и состояние живут в main(). */
typedef struct {
    tg_license_client_t *client;
    const tg_license_state_t *state;
} billing_history_ctx_t;

static tg_status_t billing_history_cb(void *user, char *out, size_t out_size, size_t *out_len)
{
    billing_history_ctx_t *ctx = user;
    if (ctx == NULL || ctx->client == NULL || ctx->state == NULL) {
        return TG_ERR_STATE;
    }
    return tg_license_payments_history(ctx->client, ctx->state, out, out_size, out_len,
                                       (int64_t)time(NULL));
}

static void on_signal(int signo)
{
    (void)signo;
    g_stop = 1;
}

static void install_signal_handlers(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    (void)sigaction(SIGINT, &sa, NULL);
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)signal(SIGPIPE, SIG_IGN);
}

static void usage(FILE *out, const char *argv0)
{
    (void)fprintf(out,
                  "usage: %s [options]\n"
                  "\n"
                  "  -c, --config PATH   путь к конфигу (по умолчанию %s)\n"
                  "  -l, --log-level LVL trace|debug|info|warn|error\n"
                  "      --check         выполнить самопроверку и выйти\n"
                  "      --license-state PATH  зашифрованный license_state.bin\n"
                  "      --license-state-key PATH  файл с 32-байтным ключом AEAD состояния\n"
                  "      --license-url URL     базовый URL сервера лицензий (https://...)\n"
                  "      --license-ca PATH     CA-сертификат сервера лицензий (PEM)\n"
                  "      --license-cert PATH   клиентский сертификат инстанса (PEM)\n"
                  "      --license-cert-key PATH  ключ клиентского сертификата (PEM)\n"
                  "      --license-spki HEX    sha256 SPKI сервера лицензий (пиннинг)\n"
                  "      --license-root-pubkey HEX  root-ключ Ed25519 для emergency_list\n"
                  "      --license-register TELEGRAM_ID:PHONE_HASH  первичный register + lease и выйти\n"
                  "      --check-license       проверить состояние лицензии и выйти\n"
                  "      --listen HOST:PORT    адрес HTTP/WS (по умолчанию 127.0.0.1:8081)\n"
                  "      --web-root PATH       каталог PWA для загрузки в память (VFS)\n"
                  "      --origin URL          ожидаемый Origin для WebSocket\n"
                  "      --session PATH        session.json с отпечатком устройства (0600)\n"
                  "      --tdlib-path PATH     libtdjson (иначе TGPWA_TDJSON_PATH или системный поиск)\n"
                  "      --api-mode MODE       default|custom: ключи проекта или свои api_id\n"
                  "      --api-id N            api_id для custom-режима\n"
                  "      --api-hash HEX|-      api_hash для custom-режима ('-' — читать из stdin)\n"
                  "      --api-credentials PATH  зашифрованный api_credentials.bin (0600)\n"
                  "      --check-api           показать режим api и выйти\n"
                  "      --push-key PATH       VAPID-ключ P-256 (32 сырых байта, 0600)\n"
                  "      --push-subject MAILTO VAPID sub (по умолчанию mailto:admin@localhost)\n"
                  "  -v, --version       версия и параметры сборки\n"
                  "  -h, --help          эта справка\n",
                  argv0, TGPWA_DEFAULT_CONFIG);
}

static int parse_log_level(const char *s, tg_log_level_t *out)
{
    if (s == NULL || out == NULL) {
        return 0;
    }
    if (strcmp(s, "trace") == 0) {
        *out = TG_LOG_LEVEL_TRACE;
    } else if (strcmp(s, "debug") == 0) {
        *out = TG_LOG_LEVEL_DEBUG;
    } else if (strcmp(s, "info") == 0) {
        *out = TG_LOG_LEVEL_INFO;
    } else if (strcmp(s, "warn") == 0) {
        *out = TG_LOG_LEVEL_WARN;
    } else if (strcmp(s, "error") == 0) {
        *out = TG_LOG_LEVEL_ERROR;
    } else {
        return 0;
    }
    return 1;
}

static int self_check(void)
{
    char hex[65];
    if (tg_sha256_hex("abc", 3, hex) != TG_OK) {
        (void)fprintf(stderr, "self-check: sha256 недоступен\n");
        return 0;
    }
    static const char expected[] =
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    if (strcmp(hex, expected) != 0) {
        (void)fprintf(stderr, "self-check: неверный sha256\n");
        return 0;
    }
    if (!tg_path_is_safe(tg_str("/index.html")) || tg_path_is_safe(tg_str("/../etc/passwd"))) {
        (void)fprintf(stderr, "self-check: path guard неисправен\n");
        return 0;
    }
    char ts[TG_LICENSE_TS_LEN];
    tg_license_format_time(0, ts);
    if (strcmp(ts, "1970-01-01T00:00:00Z") != 0) {
        (void)fprintf(stderr, "self-check: формат времени лицензии неисправен\n");
        return 0;
    }
    tg_license_state_t empty;
    tg_license_state_clear(&empty);
    if (tg_license_mode(&empty, 0) != TG_LICENSE_MODE_UNKNOWN) {
        (void)fprintf(stderr, "self-check: режим лицензии без состояния неверен\n");
        return 0;
    }
    return 1;
}

/* Ключ AEAD для license_state.bin: ровно 32 сырых байта, права не проверяем —
 * этим занимается инсталлятор (файл 0600). */
static int load_state_key(const char *path, uint8_t key[TG_AEAD_KEY_LEN])
{
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return 0;
    }
    const size_t got = fread(key, 1, TG_AEAD_KEY_LEN, f);
    const int extra = fgetc(f);
    (void)fclose(f);
    if (got != TG_AEAD_KEY_LEN || extra != EOF) {
        tg_secure_zero(key, TG_AEAD_KEY_LEN);
        return 0;
    }
    return 1;
}

static int setup_license_client(tg_license_client_t *client, const char *url,
                                const tg_license_https_config_t *https_cfg,
                                const char *root_pubkey_hex)
{
    char cert_hex[TG_LICENSE_CERT_HEX_LEN];
    if (tg_license_https_cert_fingerprint(https_cfg->cert_file, cert_hex) != TG_OK) {
        TG_LOG_ERROR("лицензия: не удалось вычислить отпечаток %s", https_cfg->cert_file);
        return 0;
    }
    if (tg_license_client_init(client, url, cert_hex) != TG_OK) {
        TG_LOG_ERROR("лицензия: некорректный URL %s", url);
        return 0;
    }
    tg_license_client_set_transport(client, tg_license_https_transport, (void *)https_cfg);
    if (root_pubkey_hex != NULL && root_pubkey_hex[0] != '\0') {
        uint8_t pk[TG_ED25519_PK_LEN];
        size_t pk_len = 0;
        if (tg_hex_decode(tg_str(root_pubkey_hex), pk, sizeof(pk), &pk_len) == TG_OK &&
            pk_len == TG_ED25519_PK_LEN) {
            (void)tg_license_client_set_root_pubkey(client, pk);
        } else {
            TG_LOG_WARN("лицензия: root pubkey должен быть 64 hex-символа");
        }
    }
    return 1;
}

/* Первичная регистрация инстанса и первый lease (вызывается инсталлятором). */
static int register_license(const char *url, const tg_license_https_config_t *https_cfg,
                            const char *root_pubkey_hex, const char *spec,
                            const char *state_path, const char *state_key_path,
                            const char *api_mode)
{
    if (spec == NULL || state_path == NULL || state_key_path == NULL) {
        return 0;
    }
    const char *colon = strchr(spec, ':');
    if (colon == NULL) {
        TG_LOG_ERROR("--license-register ожидает TELEGRAM_ID:PHONE_HASH");
        return 0;
    }
    char id_buf[32];
    const size_t id_len = (size_t)(colon - spec);
    if (id_len == 0 || id_len >= sizeof(id_buf)) {
        TG_LOG_ERROR("--license-register: некорректный telegram_id");
        return 0;
    }
    memcpy(id_buf, spec, id_len);
    id_buf[id_len] = '\0';
    char *end = NULL;
    const unsigned long long telegram_id = strtoull(id_buf, &end, 10);
    if (end == id_buf || *end != '\0' || telegram_id == 0) {
        TG_LOG_ERROR("--license-register: telegram_id должен быть положительным числом");
        return 0;
    }

    tg_license_client_t client;
    if (!setup_license_client(&client, url, https_cfg, root_pubkey_hex)) {
        return 0;
    }
    tg_license_client_set_api_mode(&client, api_mode);
    tg_license_state_t state;
    tg_license_state_clear(&state);
    const int64_t now = (int64_t)time(NULL);
    tg_status_t st = tg_license_register(&client, &state, telegram_id, colon + 1, now);
    if (st != TG_OK) {
        TG_LOG_ERROR("лицензия: register не удался (%s)", tg_status_str(st));
        tg_license_state_clear(&state);
        return 0;
    }
    st = tg_license_lease(&client, &state, "stable", now);
    if (st != TG_OK) {
        TG_LOG_ERROR("лицензия: первый lease не удался (%s)", tg_status_str(st));
        tg_license_state_clear(&state);
        return 0;
    }
    uint8_t key[TG_AEAD_KEY_LEN];
    memset(key, 0, sizeof(key));
    if (!load_state_key(state_key_path, key)) {
        TG_LOG_ERROR("лицензия: не удалось прочитать ключ состояния %s", state_key_path);
        tg_license_state_clear(&state);
        return 0;
    }
    st = tg_license_state_save(state_path, key, &state);
    tg_secure_zero(key, sizeof(key));
    if (st != TG_OK) {
        TG_LOG_ERROR("лицензия: не удалось сохранить %s (%s)", state_path, tg_status_str(st));
        tg_license_state_clear(&state);
        return 0;
    }
    (void)printf("license: instance=%s mode=%s status=%s paid_until=%s\n", state.instance_id,
                 tg_license_mode_name(tg_license_mode(&state, now)), state.status,
                 state.paid_until);
    tg_license_state_clear(&state);
    return 1;
}

/* Обновляет аренду по сети. При ошибке сети остаётся загруженное состояние
 * (режим grace/readonly), поэтому возвращаемое значение — только диагностика. */
static int refresh_license(const char *url, const tg_license_https_config_t *https_cfg,
                           const char *root_pubkey_hex, const char *state_path,
                           const char *state_key_path, tg_license_state_t *state,
                           tg_license_mode_t *mode)
{
    tg_license_client_t client;
    if (!setup_license_client(&client, url, https_cfg, root_pubkey_hex)) {
        return 0;
    }

    uint8_t key[TG_AEAD_KEY_LEN];
    memset(key, 0, sizeof(key));
    if (!load_state_key(state_key_path, key)) {
        TG_LOG_ERROR("лицензия: не удалось прочитать ключ состояния %s", state_key_path);
        return 0;
    }
    tg_license_state_clear(state);
    const tg_status_t load_st = tg_license_state_load(state_path, key, state);
    if (load_st == TG_OK) {
        tg_license_client_set_instance(&client, state->instance_id);
    } else {
        TG_LOG_WARN("лицензия: состояние %s не загружено (%s)", state_path,
                    tg_status_str(load_st));
        tg_license_state_clear(state);
    }
    if (state->instance_id[0] == '\0') {
        TG_LOG_WARN("лицензия: инстанс не зарегистрирован, требуется первичный register");
        tg_secure_zero(key, sizeof(key));
        return 0;
    }

    const int64_t now = (int64_t)time(NULL);
    const tg_status_t hb = tg_license_heartbeat(&client, state, "stable", now);
    int refreshed = 0;
    if (hb == TG_OK) {
        if (tg_license_state_save(state_path, key, state) != TG_OK) {
            TG_LOG_WARN("лицензия: не удалось сохранить %s", state_path);
        }
        refreshed = 1;
    } else {
        TG_LOG_WARN("лицензия: heartbeat не удался (%s), работаем по сохранённому состоянию",
                    tg_status_str(hb));
    }
    *mode = tg_license_mode(state, now);
    tg_secure_zero(key, sizeof(key));
    return refreshed;
}

static int parse_listen(const char *s, char *host, size_t host_size, uint16_t *port)
{
    if (s == NULL || host == NULL || port == NULL) {
        return 0;
    }
    const char *colon = strrchr(s, ':');
    if (colon == NULL || colon == s) {
        return 0;
    }
    const size_t host_len = (size_t)(colon - s);
    if (host_len >= host_size) {
        return 0;
    }
    memcpy(host, s, host_len);
    host[host_len] = '\0';
    char *end = NULL;
    const unsigned long value = strtoul(colon + 1, &end, 10);
    if (end == colon + 1 || *end != '\0' || value > 65535ul) {
        return 0;
    }
    *port = (uint16_t)value;
    return 1;
}

static int load_license_state(const char *state_path, const char *key_path,
                              tg_license_state_t *state, tg_license_mode_t *mode)
{
    uint8_t key[TG_AEAD_KEY_LEN];
    memset(key, 0, sizeof(key));
    if (!load_state_key(key_path, key)) {
        TG_LOG_ERROR("не удалось прочитать ключ состояния лицензии %s", key_path);
        return 0;
    }
    tg_license_state_clear(state);
    const tg_status_t st = tg_license_state_load(state_path, key, state);
    tg_secure_zero(key, sizeof(key));
    if (st != TG_OK) {
        TG_LOG_ERROR("состояние лицензии %s не загружено: %s", state_path, tg_status_str(st));
        return 0;
    }
    *mode = tg_license_mode(state, (int64_t)time(NULL));
    return 1;
}

/* Секрет из stdin для --api-hash - (не попадает в argv/ps). */
static int read_secret_line(char *out, size_t out_size)
{
    if (out == NULL || out_size < 2u) {
        return 0;
    }
    size_t len = 0;
    int ch = EOF;
    while ((ch = fgetc(stdin)) != EOF && ch != '\n') {
        if (len + 1u < out_size) {
            out[len++] = (char)ch;
        }
    }
    while (len > 0 && (out[len - 1] == '\r' || out[len - 1] == ' ' || out[len - 1] == '\t')) {
        len--;
    }
    out[len] = '\0';
    return len > 0;
}

/* Читает пароль PWA из файла (0600). Переводы строк в конце отбрасываются. */
static bool read_password_file(const char *path, char *out, size_t out_size)
{
    if (path == NULL || out == NULL || out_size < 2u) {
        return false;
    }
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return false;
    }
    size_t len = fread(out, 1, out_size - 1u, f);
    const int extra = fgetc(f);
    (void)fclose(f);
    if (extra != EOF) {
        return false; /* файл длиннее буфера */
    }
    while (len > 0 && (out[len - 1u] == '\n' || out[len - 1u] == '\r')) {
        len--;
    }
    out[len] = '\0';
    return len > 0;
}

static int fail_with_config(tg_config_t *cfg, bool initialized)
{
    if (initialized) {
        tg_config_free(cfg);
    }
    tg_log_close();
    return EXIT_FAILURE;
}

int main(int argc, char **argv)
{
    const char *config_path = TGPWA_DEFAULT_CONFIG;
    tg_log_level_t level = TG_LOG_LEVEL_INFO;
    int run_check = 0;
    const char *license_state_path = NULL;
    const char *license_state_key_path = NULL;
    const char *license_url = NULL;
    const char *license_ca = NULL;
    const char *license_cert = NULL;
    const char *license_cert_key = NULL;
    const char *license_spki = NULL;
    const char *license_root_pubkey = NULL;
    const char *license_register_spec = NULL;
    const char *listen_addr = NULL;
    const char *web_root = NULL;
    const char *origin = NULL;
    const char *session_path = NULL;
    const char *password_file = NULL;
    const char *push_key = NULL;
    const char *push_subject = NULL;
    const char *tdlib_path = NULL;
    const char *api_mode_text = NULL;
    const char *api_id_text = NULL;
    const char *api_hash_text = NULL;
    const char *api_credentials_path = NULL;
    int run_check_api = 0;
    int run_check_license = 0;

    static const struct option long_opts[] = {
        { "config", required_argument, NULL, 'c' },
        { "log-level", required_argument, NULL, 'l' },
        { "check", no_argument, NULL, 1 },
        { "license-state", required_argument, NULL, 2 },
        { "license-state-key", required_argument, NULL, 3 },
        { "check-license", no_argument, NULL, 4 },
        { "license-url", required_argument, NULL, 5 },
        { "license-ca", required_argument, NULL, 6 },
        { "license-cert", required_argument, NULL, 7 },
        { "license-cert-key", required_argument, NULL, 8 },
        { "license-spki", required_argument, NULL, 9 },
        { "license-root-pubkey", required_argument, NULL, 10 },
        { "license-register", required_argument, NULL, 11 },
        { "listen", required_argument, NULL, 12 },
        { "web-root", required_argument, NULL, 13 },
        { "origin", required_argument, NULL, 14 },
        { "session", required_argument, NULL, 15 },
        { "tdlib-path", required_argument, NULL, 16 },
        { "api-mode", required_argument, NULL, 17 },
        { "api-id", required_argument, NULL, 18 },
        { "api-hash", required_argument, NULL, 19 },
        { "api-credentials", required_argument, NULL, 20 },
        { "check-api", no_argument, NULL, 21 },
        { "password-file", required_argument, NULL, 22 },
        { "push-key", required_argument, NULL, 23 },
        { "push-subject", required_argument, NULL, 24 },
        { "version", no_argument, NULL, 'v' },
        { "help", no_argument, NULL, 'h' },
        { NULL, 0, NULL, 0 },
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "c:l:vh", long_opts, NULL)) != -1) {
        switch (opt) {
        case 'c':
            config_path = optarg;
            break;
        case 'l':
            if (!parse_log_level(optarg, &level)) {
                (void)fprintf(stderr, "неизвестный уровень логов: %s\n", optarg);
                return EXIT_FAILURE;
            }
            break;
        case 1:
            run_check = 1;
            break;
        case 2:
            license_state_path = optarg;
            break;
        case 3:
            license_state_key_path = optarg;
            break;
        case 4:
            run_check_license = 1;
            break;
        case 5:
            license_url = optarg;
            break;
        case 6:
            license_ca = optarg;
            break;
        case 7:
            license_cert = optarg;
            break;
        case 8:
            license_cert_key = optarg;
            break;
        case 9:
            license_spki = optarg;
            break;
        case 10:
            license_root_pubkey = optarg;
            break;
        case 11:
            license_register_spec = optarg;
            break;
        case 12:
            listen_addr = optarg;
            break;
        case 13:
            web_root = optarg;
            break;
        case 14:
            origin = optarg;
            break;
        case 15:
            session_path = optarg;
            break;
        case 16:
            tdlib_path = optarg;
            break;
        case 17:
            api_mode_text = optarg;
            break;
        case 18:
            api_id_text = optarg;
            break;
        case 19:
            api_hash_text = optarg;
            break;
        case 20:
            api_credentials_path = optarg;
            break;
        case 21:
            run_check_api = 1;
            break;
        case 22:
            password_file = optarg;
            break;
        case 23:
            push_key = optarg;
            break;
        case 24:
            push_subject = optarg;
            break;
        case 'v':
            (void)printf("tgpwa-server %s (C17, tdlib=dlopen)\n", TG_VERSION_STRING);
            return EXIT_SUCCESS;
        case 'h':
            usage(stdout, argv[0]);
            return EXIT_SUCCESS;
        default:
            usage(stderr, argv[0]);
            return EXIT_FAILURE;
        }
    }

    tg_log_set_level(level);

    if (run_check) {
        if (!self_check()) {
            return EXIT_FAILURE;
        }
        (void)printf("self-check ok\n");
        return EXIT_SUCCESS;
    }

    if (license_register_spec != NULL) {
        if (license_url == NULL || license_cert == NULL || license_cert_key == NULL ||
            license_state_path == NULL || license_state_key_path == NULL) {
            (void)fprintf(stderr,
                          "--license-register требует --license-url, --license-cert,"
                          " --license-cert-key, --license-state и --license-state-key\n");
            return EXIT_FAILURE;
        }
        tg_license_https_config_t https_cfg;
        tg_license_https_config_init(&https_cfg);
        if (license_ca != NULL) {
            (void)tg_strlcpy(https_cfg.ca_file, license_ca, sizeof(https_cfg.ca_file));
        }
        (void)tg_strlcpy(https_cfg.cert_file, license_cert, sizeof(https_cfg.cert_file));
        (void)tg_strlcpy(https_cfg.key_file, license_cert_key, sizeof(https_cfg.key_file));
        if (license_spki != NULL) {
            (void)tg_strlcpy(https_cfg.pinned_spki_sha256, license_spki,
                             sizeof(https_cfg.pinned_spki_sha256));
        }
        if (!register_license(license_url, &https_cfg, license_root_pubkey,
                              license_register_spec, license_state_path, license_state_key_path,
                              api_mode_text != NULL ? api_mode_text : "default")) {
            return EXIT_FAILURE;
        }
        return EXIT_SUCCESS;
    }

    if (run_check_license) {
        if (license_state_path == NULL || license_state_key_path == NULL) {
            (void)fprintf(stderr,
                          "--check-license требует --license-state и --license-state-key\n");
            return EXIT_FAILURE;
        }
        tg_license_state_t state;
        tg_license_mode_t mode = TG_LICENSE_MODE_UNKNOWN;
        if (!load_license_state(license_state_path, license_state_key_path, &state, &mode)) {
            return EXIT_FAILURE;
        }
        (void)printf("license: mode=%s api_mode=%s status=%s paid_until=%s grace_until=%s"
                     " emergency_v=%llu api_id=%lld\n",
                     tg_license_mode_name(mode),
                     state.api_mode[0] != '\0' ? state.api_mode : "default", state.status,
                     state.paid_until, state.grace_until,
                     (unsigned long long)state.emergency_version, (long long)state.api_id);
        tg_license_state_clear(&state);
        return (mode == TG_LICENSE_MODE_READONLY) ? 2 : EXIT_SUCCESS;
    }

    TG_LOG_INFO("tgpwa-server %s starting, config=%s", TG_VERSION_STRING, config_path);
    install_signal_handlers();

    /* Конфиг: CLI имеет приоритет над файлом. Формат — key = value с секциями. */
    tg_config_t app_cfg;
    bool cfg_initialized = false;
    bool cfg_loaded = false;
    if (tg_config_init(&app_cfg) == TG_OK) {
        cfg_initialized = true;
        if (tg_config_load(&app_cfg, config_path) == TG_OK) {
            cfg_loaded = true;
        } else {
            TG_LOG_WARN("конфиг %s не загружен, используются аргументы CLI", config_path);
        }
    }
    char listen_buf[96];
    if (listen_addr == NULL) {
        const char *host = "127.0.0.1";
        uint64_t port = 8081;
        if (cfg_loaded) {
            host = tg_config_get(&app_cfg, "listen_host", "127.0.0.1");
            (void)tg_config_get_u64(&app_cfg, "listen_port", 8081, &port);
        }
        (void)snprintf(listen_buf, sizeof(listen_buf), "%s:%llu", host,
                       (unsigned long long)port);
        listen_addr = listen_buf;
    }
    if (cfg_loaded) {
        if (web_root == NULL) {
            web_root = tg_config_get(&app_cfg, "web_root", NULL);
        }
        if (origin == NULL) {
            origin = tg_config_get(&app_cfg, "origin", NULL);
        }
        if (session_path == NULL) {
            session_path = tg_config_get(&app_cfg, "session", NULL);
        }
        if (password_file == NULL) {
            password_file = tg_config_get(&app_cfg, "pwa_password_file", NULL);
        }
        if (push_key == NULL) {
            push_key = tg_config_get(&app_cfg, "push.key", NULL);
        }
        if (push_subject == NULL) {
            push_subject = tg_config_get(&app_cfg, "push.subject", NULL);
        }
        if (tdlib_path == NULL) {
            tdlib_path = tg_config_get(&app_cfg, "tdlib.path", NULL);
        }
        if (api_mode_text == NULL) {
            api_mode_text = tg_config_get(&app_cfg, "api.mode", NULL);
        }
        if (api_credentials_path == NULL) {
            api_credentials_path = tg_config_get(&app_cfg, "api.credentials", NULL);
        }
        if (license_state_path == NULL) {
            license_state_path = tg_config_get(&app_cfg, "license.state", NULL);
        }
        if (license_state_key_path == NULL) {
            license_state_key_path = tg_config_get(&app_cfg, "license.state_key", NULL);
        }
        if (license_url == NULL) {
            license_url = tg_config_get(&app_cfg, "license.url", NULL);
        }
        if (license_ca == NULL) {
            license_ca = tg_config_get(&app_cfg, "license.ca", NULL);
        }
        if (license_cert == NULL) {
            license_cert = tg_config_get(&app_cfg, "license.cert", NULL);
        }
        if (license_cert_key == NULL) {
            license_cert_key = tg_config_get(&app_cfg, "license.cert_key", NULL);
        }
        if (license_spki == NULL) {
            license_spki = tg_config_get(&app_cfg, "license.spki", NULL);
        }
        if (license_root_pubkey == NULL) {
            license_root_pubkey = tg_config_get(&app_cfg, "license.root_pubkey", NULL);
        }
    }

    /* Режим api_id: default — общие ключи проекта из lease, custom — свои
     * ключи пользователя из зашифрованного файла. */
    tg_api_mode_t api_mode = TG_API_MODE_DEFAULT;
    const bool api_mode_explicit = (api_mode_text != NULL && api_mode_text[0] != '\0');
    if (api_mode_explicit && !tg_api_mode_parse(api_mode_text, &api_mode)) {
        TG_LOG_ERROR("неизвестный api.mode: %s (ожидается default|custom)", api_mode_text);
        return fail_with_config(&app_cfg, cfg_initialized);
    }

    if (run_check_api) {
        int rc = EXIT_SUCCESS;
        (void)printf("api: mode=%s\n", tg_api_mode_name(api_mode));
        if (api_mode == TG_API_MODE_CUSTOM) {
            if (api_credentials_path == NULL || license_state_key_path == NULL) {
                (void)fprintf(stderr,
                              "--check-api: custom-режим требует --api-credentials и"
                              " --license-state-key\n");
                rc = EXIT_FAILURE;
            } else {
                uint8_t key[TG_AEAD_KEY_LEN];
                memset(key, 0, sizeof(key));
                tg_api_credentials_t cred;
                tg_api_credentials_clear(&cred);
                if (!load_state_key(license_state_key_path, key)) {
                    (void)fprintf(stderr, "--check-api: не удалось прочитать ключ %s\n",
                                  license_state_key_path);
                    rc = EXIT_FAILURE;
                } else {
                    const tg_status_t ast = tg_api_credentials_load(api_credentials_path, key, &cred);
                    tg_secure_zero(key, sizeof(key));
                    if (ast != TG_OK) {
                        (void)fprintf(stderr, "--check-api: %s не загружены (%s)\n",
                                      api_credentials_path, tg_status_str(ast));
                        rc = EXIT_FAILURE;
                    } else {
                        (void)printf("api: api_id=%lld credentials=%s\n", (long long)cred.api_id,
                                     api_credentials_path);
                    }
                }
                tg_api_credentials_clear(&cred);
            }
        }
        if (cfg_initialized) {
            tg_config_free(&app_cfg);
        }
        tg_log_close();
        return rc;
    }

    if (api_id_text != NULL || api_hash_text != NULL) {
        if (api_mode != TG_API_MODE_CUSTOM) {
            (void)fprintf(stderr, "запись ключей требует --api-mode custom\n");
            return fail_with_config(&app_cfg, cfg_initialized);
        }
        if (api_id_text == NULL || api_hash_text == NULL || api_credentials_path == NULL ||
            license_state_key_path == NULL) {
            (void)fprintf(stderr,
                          "--api-id/--api-hash требуют --api-credentials и"
                          " --license-state-key\n");
            return fail_with_config(&app_cfg, cfg_initialized);
        }
        tg_api_credentials_t cred;
        tg_api_credentials_clear(&cred);
        char *end = NULL;
        errno = 0;
        const long long id = strtoll(api_id_text, &end, 10);
        if (errno != 0 || end == api_id_text || *end != '\0' || id <= 0 || id > 2147483647LL) {
            (void)fprintf(stderr, "--api-id должен быть положительным 32-битным числом\n");
            return fail_with_config(&app_cfg, cfg_initialized);
        }
        cred.api_id = (int64_t)id;
        if (strcmp(api_hash_text, "-") == 0) {
            if (!read_secret_line(cred.api_hash, sizeof(cred.api_hash))) {
                (void)fprintf(stderr, "не удалось прочитать api_hash из stdin\n");
                tg_api_credentials_clear(&cred);
                return fail_with_config(&app_cfg, cfg_initialized);
            }
        } else {
            (void)tg_strlcpy(cred.api_hash, api_hash_text, sizeof(cred.api_hash));
        }
        if (!tg_api_credentials_valid(&cred)) {
            (void)fprintf(stderr, "api_hash должен быть 32 hex-символа\n");
            tg_api_credentials_clear(&cred);
            return fail_with_config(&app_cfg, cfg_initialized);
        }
        uint8_t key[TG_AEAD_KEY_LEN];
        memset(key, 0, sizeof(key));
        if (!load_state_key(license_state_key_path, key)) {
            (void)fprintf(stderr, "не удалось прочитать ключ %s\n", license_state_key_path);
            tg_api_credentials_clear(&cred);
            return fail_with_config(&app_cfg, cfg_initialized);
        }
        const tg_status_t ast = tg_api_credentials_save(api_credentials_path, key, &cred);
        tg_secure_zero(key, sizeof(key));
        if (ast != TG_OK) {
            (void)fprintf(stderr, "не удалось сохранить %s (%s)\n", api_credentials_path,
                          tg_status_str(ast));
            tg_api_credentials_clear(&cred);
            return fail_with_config(&app_cfg, cfg_initialized);
        }
        (void)printf("api: mode=custom api_id=%lld сохранён в %s\n", (long long)cred.api_id,
                     api_credentials_path);
        tg_api_credentials_clear(&cred);
        if (cfg_initialized) {
            tg_config_free(&app_cfg);
        }
        tg_log_close();
        return EXIT_SUCCESS;
    }

    /* Лицензия: зашифрованная копия с диска + heartbeat до запуска сети.
     * При недоступности сервера остаёмся в grace/readonly по сохранённому
     * состоянию; без состояния и без сети — стартуем с предупреждением. */
    tg_license_state_t license_state;
    tg_license_state_clear(&license_state);
    tg_license_mode_t license_mode = TG_LICENSE_MODE_UNKNOWN;
    tg_license_client_t billing_client;
    tg_license_https_config_t billing_https_cfg;
    tg_license_https_config_init(&billing_https_cfg);
    billing_history_ctx_t billing_ctx;
    memset(&billing_ctx, 0, sizeof(billing_ctx));
    billing_ctx.state = &license_state;
    bool billing_ready = false;
    if (license_state_path != NULL && license_state_key_path != NULL && license_url != NULL &&
        license_cert != NULL && license_cert_key != NULL) {
        tg_license_https_config_t https_cfg;
        tg_license_https_config_init(&https_cfg);
        if (license_ca != NULL) {
            (void)tg_strlcpy(https_cfg.ca_file, license_ca, sizeof(https_cfg.ca_file));
        }
        (void)tg_strlcpy(https_cfg.cert_file, license_cert, sizeof(https_cfg.cert_file));
        (void)tg_strlcpy(https_cfg.key_file, license_cert_key, sizeof(https_cfg.key_file));
        if (license_spki != NULL) {
            (void)tg_strlcpy(https_cfg.pinned_spki_sha256, license_spki,
                             sizeof(https_cfg.pinned_spki_sha256));
        }
        (void)refresh_license(license_url, &https_cfg, license_root_pubkey, license_state_path,
                              license_state_key_path, &license_state, &license_mode);
        if (license_state.valid && license_state.instance_id[0] != '\0') {
            if (license_ca != NULL) {
                (void)tg_strlcpy(billing_https_cfg.ca_file, license_ca,
                                 sizeof(billing_https_cfg.ca_file));
            }
            (void)tg_strlcpy(billing_https_cfg.cert_file, license_cert,
                             sizeof(billing_https_cfg.cert_file));
            (void)tg_strlcpy(billing_https_cfg.key_file, license_cert_key,
                             sizeof(billing_https_cfg.key_file));
            if (license_spki != NULL) {
                (void)tg_strlcpy(billing_https_cfg.pinned_spki_sha256, license_spki,
                                 sizeof(billing_https_cfg.pinned_spki_sha256));
            }
            if (setup_license_client(&billing_client, license_url, &billing_https_cfg,
                                     license_root_pubkey)) {
                tg_license_client_set_instance(&billing_client, license_state.instance_id);
                billing_ctx.client = &billing_client;
                billing_ready = true;
            }
        }
        TG_LOG_INFO("лицензия: режим=%s, статус=%s, paid_until=%s, emergency_v=%llu",
                    tg_license_mode_name(license_mode), license_state.status,
                    license_state.paid_until,
                    (unsigned long long)license_state.emergency_version);
    } else if (license_state_path != NULL && license_state_key_path != NULL) {
        if (load_license_state(license_state_path, license_state_key_path, &license_state,
                               &license_mode)) {
            TG_LOG_INFO("лицензия: режим=%s (без сети), статус=%s, paid_until=%s",
                        tg_license_mode_name(license_mode), license_state.status,
                        license_state.paid_until);
        }
    } else {
        TG_LOG_WARN("состояние лицензии не задано (--license-state/--license-state-key)");
    }

    /* Эффективный режим: локальный конфиг/CLI приоритетнее значения из lease.
     * Смена режима возможна только перерегистрацией или админкой. */
    if (!api_mode_explicit && license_state.api_mode[0] != '\0') {
        (void)tg_api_mode_parse(license_state.api_mode, &api_mode);
    }

    /* Свои ключи: читаются только в custom-режиме; lease-ключи при этом
     * игнорируются и локальный файл никогда не перезаписывается. */
    tg_api_credentials_t own_api;
    tg_api_credentials_clear(&own_api);
    bool have_own_api = false;
    if (api_mode == TG_API_MODE_CUSTOM) {
        if (api_credentials_path == NULL || license_state_key_path == NULL) {
            TG_LOG_ERROR("custom-режим: не заданы api.credentials или license.state_key");
        } else {
            uint8_t key[TG_AEAD_KEY_LEN];
            memset(key, 0, sizeof(key));
            if (!load_state_key(license_state_key_path, key)) {
                TG_LOG_ERROR("custom-режим: не удалось прочитать ключ %s", license_state_key_path);
            } else {
                const tg_status_t ast =
                    tg_api_credentials_load(api_credentials_path, key, &own_api);
                tg_secure_zero(key, sizeof(key));
                if (ast == TG_OK) {
                    have_own_api = true;
                } else {
                    TG_LOG_ERROR("custom-режим: %s не загружены (%s)", api_credentials_path,
                                 tg_status_str(ast));
                }
            }
        }
    }
    TG_LOG_INFO("api: режим=%s%s", tg_api_mode_name(api_mode),
                api_mode == TG_API_MODE_CUSTOM ? " (свои ключи, лимиты сняты)"
                                               : " (ключи проекта, антиспам-лимиты)");

    char listen_host[64];
    uint16_t listen_port = 0;
    if (!parse_listen(listen_addr, listen_host, sizeof(listen_host), &listen_port)) {
        TG_LOG_ERROR("некорректный --listen (ожидается HOST:PORT): %s", listen_addr);
        tg_api_credentials_clear(&own_api);
        tg_license_state_clear(&license_state);
        return EXIT_FAILURE;
    }

    int exit_code = EXIT_SUCCESS;
    if (web_root != NULL) {
        tg_vfs_t *vfs = NULL;
        const tg_status_t vst = tg_vfs_load_dir(web_root, &vfs);
        if (vst != TG_OK) {
            TG_LOG_ERROR("не удалось загрузить PWA из %s: %s", web_root, tg_status_str(vst));
            tg_api_credentials_clear(&own_api);
            tg_license_state_clear(&license_state);
            return EXIT_FAILURE;
        }
        /* fail-closed: без mlock ассеты не держим. */
        if (tg_vfs_lock(vfs) != TG_OK) {
            TG_LOG_ERROR("mlock PWA не удался, отказываемся от бандла");
            tg_vfs_release(vfs);
            tg_api_credentials_clear(&own_api);
            tg_license_state_clear(&license_state);
            return EXIT_FAILURE;
        }
        /* libtdjson грузится через dlopen: сервер собирается без TDLib и без
         * неё работает, честно отвечая 503 tdlib_not_ready. */
        tg_tdlib_dl_t *tdlib_dl = tg_tdlib_dl_open(tdlib_path);
        tg_tdlib_backend_t tdlib_backend;
        bool tdlib_ready = false;
        if (tdlib_dl != NULL && tg_tdlib_dl_path(tdlib_dl) != NULL &&
            tg_tdlib_dl_backend(tdlib_dl, &tdlib_backend) == TG_OK) {
            tdlib_ready = true;
            TG_LOG_INFO("TDLib: подключена %s", tg_tdlib_dl_path(tdlib_dl));
        } else {
            TG_LOG_WARN("TDLib: %s; Telegram-транспорт отключён",
                        tdlib_dl != NULL ? tg_tdlib_dl_error(tdlib_dl)
                                         : "не удалось создать загрузчик");
        }

        tg_tdlib_router_t *tdlib_router =
            tg_tdlib_router_create(api_mode == TG_API_MODE_CUSTOM);
        tg_tdlib_worker_t *tdlib_worker =
            tg_tdlib_worker_create(tdlib_ready ? &tdlib_backend : NULL, NULL);
        if (tdlib_router == NULL || tdlib_worker == NULL) {
            TG_LOG_ERROR("не удалось создать JSON-роутер/воркер TDLib");
            tg_tdlib_worker_destroy(tdlib_worker);
            tg_tdlib_router_destroy(tdlib_router);
            tg_tdlib_dl_close(tdlib_dl);
            tg_vfs_release(vfs);
            tg_api_credentials_clear(&own_api);
            tg_license_state_clear(&license_state);
            return EXIT_FAILURE;
        }
        if (tdlib_ready && tg_tdlib_worker_start(tdlib_worker) != TG_OK) {
            TG_LOG_ERROR("TDLib: не удалось запустить воркер, транспорт отключён");
            tdlib_ready = false;
        }

        /* Устройство: session.json (0600) либо первый User-Agent браузера. */
        tg_auth_device_t auth_device;
        tg_auth_device_defaults(&auth_device);
        bool auth_locked = false;
        if (session_path != NULL) {
            const tg_status_t sst = tg_auth_device_load(session_path, &auth_device);
            if (sst == TG_OK) {
                auth_locked = true;
                TG_LOG_INFO("устройство зафиксировано: %s / %s", auth_device.device_model,
                            auth_device.system_version);
            } else {
                TG_LOG_INFO("session.json %s не загружен (%s): устройство определит User-Agent",
                            session_path, tg_status_str(sst));
            }
        }
        tg_auth_t *auth = tg_auth_create(&auth_device, auth_locked);
        if (auth == NULL) {
            TG_LOG_ERROR("не удалось создать контекст авторизации");
            tg_tdlib_worker_destroy(tdlib_worker);
            tg_tdlib_router_destroy(tdlib_router);
            tg_tdlib_dl_close(tdlib_dl);
            tg_vfs_release(vfs);
            tg_api_credentials_clear(&own_api);
            tg_license_state_clear(&license_state);
            return EXIT_FAILURE;
        }
        if (session_path != NULL) {
            tg_auth_set_session_path(auth, session_path);
        }
        if (api_mode == TG_API_MODE_CUSTOM && have_own_api) {
            tg_auth_set_api(auth, own_api.api_id, own_api.api_hash);
            TG_LOG_INFO("api: используются собственные ключи (api_id=%lld)",
                        (long long)own_api.api_id);
        } else if (api_mode == TG_API_MODE_DEFAULT && license_state.api_id > 0 &&
                   license_state.api_hash[0] != '\0') {
            tg_auth_set_api(auth, license_state.api_id, license_state.api_hash);
        } else {
            TG_LOG_WARN("api_id/api_hash отсутствуют: setTdlibParameters не будет отправлен");
        }

        /* Реестр медиафайлов: TDLib сообщает пути в updateFile. */
        tg_media_t *media = tg_media_create();
        if (media == NULL) {
            TG_LOG_ERROR("не удалось создать реестр медиафайлов");
            tg_auth_destroy(auth);
            tg_tdlib_worker_destroy(tdlib_worker);
            tg_tdlib_router_destroy(tdlib_router);
            tg_tdlib_dl_close(tdlib_dl);
            tg_vfs_release(vfs);
            tg_api_credentials_clear(&own_api);
            tg_license_state_clear(&license_state);
            return EXIT_FAILURE;
        }
        tg_media_set_root(media, tg_auth_device(auth)->files_directory);

        /* Аутентификация PWA: пароль из файла → scrypt-хеш, сессии в RAM. */
        tg_password_t pwa_password;
        memset(&pwa_password, 0, sizeof(pwa_password));
        tg_session_store_t *sessions = NULL;
        if (password_file != NULL) {
            char plain[512];
            if (!read_password_file(password_file, plain, sizeof(plain))) {
                TG_LOG_ERROR("не удалось прочитать пароль PWA из %s", password_file);
                tg_auth_destroy(auth);
                tg_tdlib_worker_destroy(tdlib_worker);
                tg_tdlib_router_destroy(tdlib_router);
                tg_tdlib_dl_close(tdlib_dl);
                tg_vfs_release(vfs);
                tg_api_credentials_clear(&own_api);
                tg_license_state_clear(&license_state);
                return EXIT_FAILURE;
            }
            const tg_status_t pst = tg_password_from_plaintext(&pwa_password, plain);
            tg_secure_zero(plain, sizeof(plain));
            if (pst != TG_OK) {
                TG_LOG_ERROR("не удалось инициализировать пароль PWA: %s", tg_status_str(pst));
                tg_password_clear(&pwa_password);
                tg_auth_destroy(auth);
                tg_tdlib_worker_destroy(tdlib_worker);
                tg_tdlib_router_destroy(tdlib_router);
                tg_tdlib_dl_close(tdlib_dl);
                tg_vfs_release(vfs);
                tg_api_credentials_clear(&own_api);
                tg_license_state_clear(&license_state);
                return EXIT_FAILURE;
            }
            sessions = tg_session_store_create(0, 0);
            if (sessions == NULL) {
                TG_LOG_ERROR("не удалось создать хранилище cookie-сессий");
                tg_password_clear(&pwa_password);
                tg_auth_destroy(auth);
                tg_tdlib_worker_destroy(tdlib_worker);
                tg_tdlib_router_destroy(tdlib_router);
                tg_tdlib_dl_close(tdlib_dl);
                tg_vfs_release(vfs);
                tg_api_credentials_clear(&own_api);
                tg_license_state_clear(&license_state);
                return EXIT_FAILURE;
            }
            TG_LOG_INFO("PWA: аутентификация включена (cookie-сессии, TTL 7 дней)");
        } else {
            TG_LOG_WARN("PWA: --password-file не задан, аутентификация отключена");
        }

        tg_push_t *push = tg_push_create(push_key, push_subject);
        if (push == NULL) {
            TG_LOG_WARN("push: Web Push отключён (проверьте --push-key)");
        } else {
            TG_LOG_INFO("push: Web Push включён (VAPID key=%s)",
                        tg_push_public_key(push));
        }

        tg_httpd_config_t hcfg;
        memset(&hcfg, 0, sizeof(hcfg));
        hcfg.host = listen_host;
        hcfg.port = listen_port;
        hcfg.vfs = vfs;
        hcfg.origin = origin;
        hcfg.license = license_state.valid ? &license_state : NULL;
        hcfg.tdlib = tdlib_worker;
        hcfg.router = tdlib_router;
        hcfg.auth = auth;
        hcfg.media = media;
        hcfg.push = push;
        hcfg.password = (password_file != NULL) ? &pwa_password : NULL;
        hcfg.sessions = sessions;
        if (billing_ready) {
            hcfg.billing_history = billing_history_cb;
            hcfg.billing_history_user = &billing_ctx;
        }
        tg_httpd_t *httpd = tg_httpd_create(&hcfg);
        if (httpd == NULL) {
            TG_LOG_ERROR("не удалось поднять HTTP/WS на %s:%u", listen_host,
                         (unsigned)listen_port);
            tg_session_store_destroy(sessions);
            tg_password_clear(&pwa_password);
            tg_push_destroy(push);
            tg_media_destroy(media);
            tg_auth_destroy(auth);
            tg_tdlib_worker_destroy(tdlib_worker);
            tg_tdlib_router_destroy(tdlib_router);
            tg_tdlib_dl_close(tdlib_dl);
            tg_vfs_release(vfs);
            tg_api_credentials_clear(&own_api);
            tg_license_state_clear(&license_state);
            return EXIT_FAILURE;
        }
        TG_LOG_INFO("HTTP/WS слушает %s:%u, VFS: %zu файлов, %zu байт", listen_host,
                    (unsigned)tg_httpd_port(httpd), tg_vfs_file_count(vfs), tg_vfs_bytes(vfs));
        exit_code = tg_httpd_run(httpd, &g_stop);
        tg_httpd_destroy(httpd);
        tg_session_store_destroy(sessions);
        tg_password_clear(&pwa_password);
        tg_push_destroy(push);
        tg_media_destroy(media);
        tg_auth_destroy(auth);
        tg_tdlib_worker_destroy(tdlib_worker);
        tg_tdlib_router_destroy(tdlib_router);
        tg_tdlib_dl_close(tdlib_dl);
        tg_vfs_release(vfs);
        tg_api_credentials_clear(&own_api);
    } else {
        TG_LOG_WARN("--web-root не задан: PWA не раздаётся, сервер ждёт сигнал");
        while (!g_stop) {
            (void)pause();
        }
    }

    TG_LOG_INFO("tgpwa-server stopping: signal received");
    tg_api_credentials_clear(&own_api);
    tg_license_state_clear(&license_state);
    if (cfg_initialized) {
        tg_config_free(&app_cfg);
    }
    tg_log_close();
    return exit_code;
}

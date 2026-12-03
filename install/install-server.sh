#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Идемпотентный установщик пользовательского инстанса TGPWA на VPS:
# зависимости, пользователь и каталоги, бинарь и PWA, PKI (серверный и
# клиентский mTLS-CA), конфиг, systemd, Caddy, первый lease, smoke-test,
# .mobileconfig и QR.
#
# Запуск (после чтения и проверки подписи):
#   sudo bash install-server.sh --domain tg.example.com --email admin@example.com \
#        --license-url https://lic.example.com:8443 --telegram-id 123456789 \
#        --phone-hash '<hex>'
#
# Флаги: --dry-run, --upgrade, --uninstall, --answer-file FILE, --version X.Y.Z,
#        --no-caddy, --offline, --source-dir DIR.

set -euo pipefail

VERSION="0.1.0"
PREFIX="/opt/tgpwa"
ETC="/etc/tgpwa"
VAR="/var/lib/tgpwa"
LOG="/var/log/tgpwa-install.log"
UNIT="/etc/systemd/system/tgpwa-server.service"
CADDYFILE="/etc/caddy/Caddyfile"
CADDY_MARKER="# managed by tgpwa install-server.sh"

DRY_RUN=0
UPGRADE=0
UNINSTALL=0
NO_CADDY=0
OFFLINE=0
NON_INTERACTIVE=0
ANSWER_FILE=""
SECRETS_FILE=""
SOURCE_DIR=""
RELEASE_BASE=""
RELEASE_SHA256=""
DOMAIN=""
EMAIL=""
LICENSE_URL=""
LICENSE_CA=""
LICENSE_SPKI=""
ROOT_PUBKEY=""
TELEGRAM_ID=""
PHONE_HASH=""
API_MODE="default"
API_ID=""
API_HASH=""
API_HASH_FILE=""
CLIENT_NAME="phone"
P12_PASSWORD=""
PWA_PASSWORD=""

PROG="$(basename "$0")"
SECRETS=()

mask_text() {
    local text="$1" secret
    for secret in "${SECRETS[@]}"; do
        [ -n "$secret" ] && text="${text//"$secret"/***}"
    done
    printf '%s' "$text"
}

register_secret() {
    [ -n "$1" ] && SECRETS+=("$1")
}

log() {
    local line
    line="$(date -Is) $(mask_text "$*")"
    echo "$line" >&2
    if [ "$DRY_RUN" -eq 0 ] && [ -w "$(dirname "$LOG")" ]; then
        echo "$line" >>"$LOG" 2>/dev/null || true
    fi
}

step() {
    printf 'TGPWA_STEP %s %s %s\n' "$1" "$2" "$3" >&2
}

progress() {
    printf 'TGPWA_PROGRESS %s %s\n' "$1" "$2" >&2
}

die() {
    log "ОШИБКА: $*"
    log "Диагностика: tgpwa-doctor; лог: $LOG"
    exit 1
}

run() {
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '+ %s\n' "$(mask_text "$*")"
    else
        "$@"
    fi
}

write_file() {
    local path="$1" mode="$2" tmp
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '+ write %s (%s)\n' "$path" "$mode"
        cat >/dev/null
        return
    fi
    mkdir -p "$(dirname "$path")"
    tmp="$(mktemp)"
    cat >"$tmp"
    chmod "$mode" "$tmp"
    mv "$tmp" "$path"
}

usage() {
    cat <<EOF
usage: $PROG [options]

  --domain DOMAIN        публичный домен инстанса (обязателен)
  --email EMAIL          email для ACME (Caddy)
  --license-url URL      сервер лицензий (https://...)
  --license-ca PATH      CA сервера лицензий (PEM)
  --license-spki HEX     sha256 SPKI сервера лицензий (пиннинг)
  --root-pubkey HEX      root-ключ Ed25519 для emergency_list
  --telegram-id ID       Telegram ID владельца (для первого lease)
  --phone-hash HEX       phone_hash из регистрации (для первого lease)
  --api-mode MODE        default (ключи проекта) или custom (свои ключи)
  --api-id N             api_id для custom-режима
  --api-hash HEX         api_hash для custom-режима (лучше --api-hash-file)
  --api-hash-file PATH   файл с api_hash (не попадает в ps)
  --client-name NAME     имя клиентского сертификата (по умолчанию phone)
  --p12-password PASS    пароль PKCS#12 (по умолчанию генерируется)
  --pwa-password PASS    пароль входа в PWA (по умолчанию генерируется)
  --source-dir DIR       каталог с bin/tgpwa-server и web/
  --version X.Y.Z        версия артефактов (для загрузки)
  --release-base URL     базовый URL релиза (по умолчанию GitHub DWW2026)
  --release-sha256 HEX   ожидаемый sha256 архива tgpwa-server
  --answer-file FILE     KEY=VALUE с параметрами
  --secrets-file FILE    PWA_PASSWORD, P12_PASSWORD, API_HASH (права 0600)
  --non-interactive      без вопросов (для GUI и CI)
  --dry-run              показать действия, ничего не менять
  --upgrade              обновить бинарь и PWA, не трогая PKI и конфиг
  --uninstall            остановить и удалить программу (данные сохранить)
  --no-caddy             не настраивать Caddy
  --offline              не скачивать артефакты
  -h, --help             эта справка
EOF
}

load_answer_file() {
    local file="$1"
    [ -r "$file" ] || die "answer-file не читается: $file"
    local line key value
    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%%#*}"
        line="$(printf '%s' "$line" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
        [ -z "$line" ] && continue
        case "$line" in
            *=*) ;;
            *) die "answer-file: ожидается KEY=VALUE: $line" ;;
        esac
        key="${line%%=*}"
        value="${line#*=}"
        value="${value%\"}"
        value="${value#\"}"
        case "$key" in
            DOMAIN) DOMAIN="$value" ;;
            EMAIL) EMAIL="$value" ;;
            LICENSE_URL) LICENSE_URL="$value" ;;
            LICENSE_CA) LICENSE_CA="$value" ;;
            LICENSE_SPKI) LICENSE_SPKI="$value" ;;
            ROOT_PUBKEY) ROOT_PUBKEY="$value" ;;
            TELEGRAM_ID) TELEGRAM_ID="$value" ;;
            PHONE_HASH) PHONE_HASH="$value" ;;
            API_MODE) API_MODE="$value" ;;
            API_ID) API_ID="$value" ;;
            API_HASH) API_HASH="$value" ;;
            API_HASH_FILE) API_HASH_FILE="$value" ;;
            CLIENT_NAME) CLIENT_NAME="$value" ;;
            P12_PASSWORD) P12_PASSWORD="$value" ;;
            PWA_PASSWORD) PWA_PASSWORD="$value"; register_secret "$value" ;;
            VERSION) VERSION="$value" ;;
            RELEASE_BASE) RELEASE_BASE="$value" ;;
            RELEASE_SHA256) RELEASE_SHA256="$value" ;;
            *) log "answer-file: неизвестный ключ $key (игнорируется)" ;;
        esac
    done <"$file"
}

load_secrets_file() {
    local file="$1" mode line key value
    [ -r "$file" ] || die "secrets-file не читается: $file"
    mode="$(stat -c '%a' "$file" 2>/dev/null || echo '')"
    case "$mode" in
        400|600) ;;
        *) die "secrets-file должен иметь права 0400 или 0600, сейчас: ${mode:-unknown}" ;;
    esac
    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%%#*}"
        line="$(printf '%s' "$line" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
        [ -z "$line" ] && continue
        case "$line" in
            *=*) ;;
            *) die "secrets-file: ожидается KEY=VALUE: $line" ;;
        esac
        key="${line%%=*}"
        value="${line#*=}"
        value="${value%\"}"
        value="${value#\"}"
        case "$key" in
            PWA_PASSWORD) PWA_PASSWORD="$value"; register_secret "$value" ;;
            P12_PASSWORD) P12_PASSWORD="$value"; register_secret "$value" ;;
            API_HASH) API_HASH="$value"; register_secret "$value" ;;
            *) log "secrets-file: неизвестный ключ $key (игнорируется)" ;;
        esac
    done <"$file"
}

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --domain) DOMAIN="${2:-}"; shift 2 ;;
            --email) EMAIL="${2:-}"; shift 2 ;;
            --license-url) LICENSE_URL="${2:-}"; shift 2 ;;
            --license-ca) LICENSE_CA="${2:-}"; shift 2 ;;
            --license-spki) LICENSE_SPKI="${2:-}"; shift 2 ;;
            --root-pubkey) ROOT_PUBKEY="${2:-}"; shift 2 ;;
            --telegram-id) TELEGRAM_ID="${2:-}"; shift 2 ;;
            --phone-hash) PHONE_HASH="${2:-}"; shift 2 ;;
            --api-mode) API_MODE="${2:-}"; shift 2 ;;
            --api-id) API_ID="${2:-}"; shift 2 ;;
            --api-hash) API_HASH="${2:-}"; shift 2 ;;
            --api-hash-file) API_HASH_FILE="${2:-}"; shift 2 ;;
            --client-name) CLIENT_NAME="${2:-}"; shift 2 ;;
            --p12-password) P12_PASSWORD="${2:-}"; shift 2 ;;
            --pwa-password) PWA_PASSWORD="${2:-}"; shift 2 ;;
            --source-dir) SOURCE_DIR="${2:-}"; shift 2 ;;
            --version) VERSION="${2:-}"; shift 2 ;;
            --release-base) RELEASE_BASE="${2:-}"; shift 2 ;;
            --release-sha256) RELEASE_SHA256="${2:-}"; shift 2 ;;
            --answer-file) ANSWER_FILE="${2:-}"; shift 2 ;;
            --secrets-file) SECRETS_FILE="${2:-}"; shift 2 ;;
            --non-interactive) NON_INTERACTIVE=1; shift ;;
            --dry-run) DRY_RUN=1; shift ;;
            --upgrade) UPGRADE=1; shift ;;
            --uninstall) UNINSTALL=1; shift ;;
            --no-caddy) NO_CADDY=1; shift ;;
            --offline) OFFLINE=1; shift ;;
            -h|--help) usage; exit 0 ;;
            *) die "неизвестный аргумент: $1 (см. --help)" ;;
        esac
    done
    if [ -n "$ANSWER_FILE" ]; then
        load_answer_file "$ANSWER_FILE"
    fi
    if [ -n "$SECRETS_FILE" ]; then
        load_secrets_file "$SECRETS_FILE"
    fi
    [ -n "$PWA_PASSWORD" ] && register_secret "$PWA_PASSWORD"
    [ -n "$P12_PASSWORD" ] && register_secret "$P12_PASSWORD"
    [ -n "$API_HASH" ] && register_secret "$API_HASH"
}

require_root() {
    if [ "$(id -u)" -ne 0 ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            log "предупреждение: --dry-run без root, часть проверок недоступна"
        else
            die "нужны права root"
        fi
    fi
}

detect_distro() {
    [ -r /etc/os-release ] || die "нет /etc/os-release"
    # shellcheck disable=SC1091
    . /etc/os-release
    case "${ID:-}" in
        debian|ubuntu) PKG=apt ;;
        rhel|fedora|centos|rocky|almalinux) PKG=dnf ;;
        *) die "неподдерживаемый дистрибутив: ${ID:-unknown}" ;;
    esac
    log "дистрибутив: ${PRETTY_NAME:-$ID} ($PKG)"
}

pkg_install() {
    if [ "$PKG" = "apt" ]; then
        run env DEBIAN_FRONTEND=noninteractive apt-get update -y
        run env DEBIAN_FRONTEND=noninteractive apt-get install -y "$@"
    else
        run dnf install -y "$@"
    fi
}

target_arch() {
    case "$(uname -m)" in
        x86_64|amd64) printf 'amd64' ;;
        aarch64|arm64) printf 'arm64' ;;
        *) die "неподдерживаемая архитектура: $(uname -m)" ;;
    esac
}

preflight() {
    log "preflight"
    log "архитектура: $(uname -m) -> $(target_arch)"
    command -v systemctl >/dev/null 2>&1 || log "предупреждение: systemd не найден"

    case "$API_MODE" in
        default|custom) ;;
        *) die "api-mode должен быть default или custom: $API_MODE" ;;
    esac

    local free_kb
    free_kb="$(df -Pk /opt 2>/dev/null | awk 'NR==2 {print $4}')"
    if [ -n "$free_kb" ] && [ "$free_kb" -lt 524288 ]; then
        log "предупреждение: меньше 512 МБ свободного места на /opt"
    fi

    if [ -n "$DOMAIN" ]; then
        if command -v getent >/dev/null 2>&1; then
            if ! getent hosts "$DOMAIN" >/dev/null 2>&1; then
                log "предупреждение: DNS для $DOMAIN пока не разрешается"
            fi
        fi
    else
        log "предупреждение: --domain не задан, Caddy/Origin будут неполными"
    fi
}

install_dependencies() {
    log "зависимости"
    local missing=()
    for tool in curl openssl tar gzip; do
        command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
    done
    if [ ${#missing[@]} -gt 0 ]; then
        if [ "$PKG" = "apt" ]; then
            pkg_install ca-certificates "${missing[@]}" zlib1g
        else
            pkg_install ca-certificates "${missing[@]}" zlib
        fi
    fi

    if ! command -v qrencode >/dev/null 2>&1; then
        pkg_install qrencode 2>/dev/null || log "предупреждение: qrencode не установлен, QR не будет"
    fi

    if ! ldconfig -p 2>/dev/null | grep -q 'libtdjson'; then
        log "предупреждение: libtdjson не найдена — сервер запустится без Telegram"
        log "              установите пакет TDLib или соберите libtdjson отдельно"
    fi

    if [ "$NO_CADDY" -eq 0 ] && ! command -v caddy >/dev/null 2>&1; then
        log "установка Caddy"
        pkg_install caddy 2>/dev/null || {
            log "предупреждение: не удалось установить caddy автоматически"
            log "              установите Caddy вручную и повторите с --no-caddy"
        }
    fi
}

setup_user_and_dirs() {
    log "пользователь и каталоги"
    if ! id -u tgpwa >/dev/null 2>&1; then
        run useradd --system --home-dir "$PREFIX" --shell /usr/sbin/nologin tgpwa
    fi
    run install -d -m 0755 -o root -g root "$PREFIX" "$PREFIX/bin" "$PREFIX/web"
    run install -d -m 0700 -o tgpwa -g tgpwa "$VAR"
    run install -d -m 0700 -o root -g root "$ETC" "$ETC/pki"
}

find_local_artifacts() {
    local dir="$1"
    BIN_SRC=""
    WEB_SRC=""
    for candidate in "$dir/build/bin/tgpwa-server" "$dir/bin/tgpwa-server" "$dir/tgpwa-server"; do
        if [ -x "$candidate" ]; then
            BIN_SRC="$candidate"
            break
        fi
    done
    for candidate in "$dir/web" "$dir/dist/web"; do
        if [ -f "$candidate/index.html" ]; then
            WEB_SRC="$candidate"
            break
        fi
    done
}

fetch_artifacts() {
    local arch base tmpdir
    arch="$(target_arch)"
    base="${RELEASE_BASE:-${TGPWA_RELEASE_URL:-https://github.com/DWW2026/tgpwa-server/releases/download/v$VERSION}}"
    tmpdir="$(mktemp -d)"
    log "загрузка артефактов v$VERSION (linux-$arch)"
    run curl -fsSL "$base/tgpwa-server-linux-$arch.tar.gz" -o "$tmpdir/tgpwa-server-linux-$arch.tar.gz"
    run curl -fsSL "$base/tgpwa-web-$VERSION.tar.gz" -o "$tmpdir/tgpwa-web-$VERSION.tar.gz"
    run curl -fsSL "$base/sha256sums.txt" -o "$tmpdir/sha256sums.txt"
    curl -fsSL "$base/sha256sums.txt.minisig" -o "$tmpdir/sha256sums.txt.minisig" 2>/dev/null || true
    if [ "$DRY_RUN" -eq 0 ]; then
        if [ -n "$RELEASE_SHA256" ]; then
            printf '%s  %s\n' "$RELEASE_SHA256" "tgpwa-server-linux-$arch.tar.gz" |
                ( cd "$tmpdir" && sha256sum -c - ) || die "несовпадение --release-sha256"
        fi
        if [ -s "$tmpdir/sha256sums.txt.minisig" ]; then
            if command -v minisign >/dev/null 2>&1 && [ -n "${TGPWA_MINISIGN_PUBKEY:-}" ]; then
                printf '%s\n' "$TGPWA_MINISIGN_PUBKEY" > "$tmpdir/minisign.pub"
                minisign -Vm "$tmpdir/sha256sums.txt" -p "$tmpdir/minisign.pub" ||
                    die "подпись sha256sums.txt неверна"
            else
                log "предупреждение: подпись есть, но minisign/TGPWA_MINISIGN_PUBKEY не заданы"
                log "              проверяется только sha256"
            fi
        fi
        ( cd "$tmpdir" && grep -E "tgpwa-(server-linux-$arch|web-$VERSION)\\.tar\\.gz" sha256sums.txt |
            sha256sum -c - ) || die "несовпадение sha256 артефактов"
        mkdir -p "$tmpdir/src"
        tar -xzf "$tmpdir/tgpwa-server-linux-$arch.tar.gz" -C "$tmpdir/src"
        tar -xzf "$tmpdir/tgpwa-web-$VERSION.tar.gz" -C "$tmpdir/src"
        find_local_artifacts "$tmpdir/src"
    fi
    SOURCE_DIR="$tmpdir/src"
}

resolve_artifacts() {
    if [ -z "$SOURCE_DIR" ] && [ -n "${TGPWA_ARTIFACT_DIR:-}" ]; then
        SOURCE_DIR="$TGPWA_ARTIFACT_DIR"
    fi
    if [ -z "$SOURCE_DIR" ]; then
        SOURCE_DIR="$(cd "$(dirname "$0")/.." && pwd)"
    fi
    find_local_artifacts "$SOURCE_DIR"
    if [ -z "$BIN_SRC" ] || [ -z "$WEB_SRC" ]; then
        if [ "$OFFLINE" -eq 1 ]; then
            die "не найдены bin/tgpwa-server и web/ в $SOURCE_DIR (--offline)"
        fi
        fetch_artifacts
    fi
    [ -n "$BIN_SRC" ] || die "не найден бинарь tgpwa-server"
    [ -n "$WEB_SRC" ] || die "не найден каталог PWA (web/index.html)"
    log "бинарь: $BIN_SRC"
    log "PWA:    $WEB_SRC"
}

install_program() {
    log "установка программы"
    run install -m 0755 "$BIN_SRC" "$PREFIX/bin/tgpwa-server"
    run rm -rf "$PREFIX/web"
    run install -d -m 0755 "$PREFIX/web"
    run cp -a "$WEB_SRC/." "$PREFIX/web/"

    for tool in tgpwa-cert tgpwa-mobileconfig tgpwa-doctor; do
        local src="$SOURCE_DIR/tools/$tool"
        if [ -f "$src" ]; then
            run install -m 0755 "$src" "/usr/local/bin/$tool"
        fi
    done
}

generate_pki() {
    local cert_tool
    cert_tool="$(command -v tgpwa-cert || true)"
    if [ -z "$cert_tool" ]; then
        cert_tool="$SOURCE_DIR/tools/tgpwa-cert"
    fi
    [ -x "$cert_tool" ] || die "не найден tgpwa-cert"

    if [ ! -f "$ETC/pki/server-ca.pem" ] || [ ! -f "$ETC/pki/client-ca.pem" ]; then
        log "генерация PKI"
        run "$cert_tool" init --dir "$ETC/pki" --domain "${DOMAIN:-localhost}"
    else
        log "PKI уже существует, CA не перегенерируются"
        if [ -n "$DOMAIN" ] && [ ! -f "$ETC/pki/server.pem" ]; then
            run "$cert_tool" server --dir "$ETC/pki" --domain "$DOMAIN"
        fi
    fi

    local client_dir="$ETC/pki/clients"
    local password_file="$client_dir/$CLIENT_NAME.password"
    if [ -z "$P12_PASSWORD" ]; then
        if [ -f "$password_file" ]; then
            P12_PASSWORD="$(cat "$password_file")"
        else
            P12_PASSWORD="$(openssl rand -base64 18 | tr -d '/+=' | cut -c1-20)"
            if [ "$DRY_RUN" -eq 0 ]; then
                mkdir -p "$client_dir"
                printf '%s\n' "$P12_PASSWORD" >"$password_file"
                chmod 0600 "$password_file"
            fi
        fi
    fi
    register_secret "$P12_PASSWORD"

    if [ ! -f "$client_dir/$CLIENT_NAME.pem" ]; then
        log "выпуск клиентского сертификата $CLIENT_NAME"
        run "$cert_tool" client --dir "$ETC/pki" --name "$CLIENT_NAME" \
            --password "$P12_PASSWORD"
    else
        log "клиентский сертификат $CLIENT_NAME уже существует"
    fi
}

write_config() {
    local api_section="
[api]
mode = ${API_MODE}"
    if [ "$API_MODE" = "custom" ]; then
        api_section="$api_section
credentials = $ETC/api_credentials.bin"
    fi
    local license_section=""
    if [ -n "$LICENSE_URL" ]; then
        license_section="
[license]
url = $LICENSE_URL
state = $VAR/license_state.bin
state_key = $ETC/license_state.key"
        if [ -f "$ETC/pki/instance.pem" ]; then
            license_section="$license_section
cert = $ETC/pki/instance.pem
cert_key = $ETC/pki/instance.key"
        fi
        if [ -n "$LICENSE_CA" ] && [ -f "$LICENSE_CA" ]; then
            license_section="$license_section
ca = $LICENSE_CA"
        fi
        if [ -n "$LICENSE_SPKI" ]; then
            license_section="$license_section
spki = $LICENSE_SPKI"
        fi
        if [ -n "$ROOT_PUBKEY" ]; then
            license_section="$license_section
root_pubkey = $ROOT_PUBKEY"
        fi
    fi

    # VAPID-ключ Web Push: 32 сырых байта P-256, при --upgrade не перезаписывается.
    if [ ! -f "$ETC/push-vapid.key" ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            log "+ сгенерировать $ETC/push-vapid.key (32 байта)"
        else
            mkdir -p "$ETC"
            openssl rand 32 >"$ETC/push-vapid.key"
            chmod 0600 "$ETC/push-vapid.key"
        fi
    fi
    local push_section="[push]
key = $ETC/push-vapid.key
subject = mailto:${EMAIL:-admin@localhost}"

    # Пароль PWA: файл 0600, при --upgrade существующий не перезаписывается.
    if [ ! -f "$ETC/pwa-password" ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            log "+ сгенерировать $ETC/pwa-password (32 hex)"
        else
            mkdir -p "$ETC"
            if [ -n "$PWA_PASSWORD" ]; then
                printf '%s\n' "$PWA_PASSWORD" >"$ETC/pwa-password"
            else
                openssl rand -hex 16 >"$ETC/pwa-password"
            fi
            chmod 0600 "$ETC/pwa-password"
        fi
    fi

    write_file "$ETC/server.conf" 0600 <<EOF
# SPDX-License-Identifier: AGPL-3.0-only
# Конфиг TGPWA. CLI-флаги имеют приоритет над значениями здесь.

listen_host = 127.0.0.1
listen_port = 8081
web_root = $PREFIX/web
origin = https://${DOMAIN:-localhost}
session = $VAR/session.json
pwa_password_file = $ETC/pwa-password
$api_section
$license_section
$push_section
EOF

    if [ ! -f "$ETC/license_state.key" ]; then
        if [ "$DRY_RUN" -eq 1 ]; then
            log "+ сгенерировать $ETC/license_state.key (32 байта)"
        else
            openssl rand 32 >"$ETC/license_state.key"
            chmod 0600 "$ETC/license_state.key"
        fi
    fi
}

write_unit() {
    write_file "$UNIT" 0644 <<EOF
# SPDX-License-Identifier: AGPL-3.0-only
[Unit]
Description=TGPWA instance server (Telegram PWA gateway)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=tgpwa
Group=tgpwa
ExecStart=$PREFIX/bin/tgpwa-server --config $ETC/server.conf
Restart=on-failure
RestartSec=3s
TimeoutStopSec=20s
KillSignal=SIGTERM

LimitMEMLOCK=infinity
LimitNOFILE=65536
LimitCORE=0
UMask=0077

NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM

ReadWritePaths=$VAR
StateDirectory=tgpwa
StateDirectoryMode=0700
RuntimeDirectory=tgpwa
LogsDirectory=tgpwa

StandardOutput=journal
StandardError=journal
SyslogIdentifier=tgpwa-server

[Install]
WantedBy=multi-user.target
EOF

    run systemctl daemon-reload
}

setup_caddy() {
    if [ "$NO_CADDY" -eq 1 ]; then
        log "Caddy пропущен (--no-caddy)"
        return
    fi
    if ! command -v caddy >/dev/null 2>&1; then
        log "предупреждение: caddy не установлен, mTLS-терминация не настроена"
        return
    fi
    [ -n "$DOMAIN" ] || die "для Caddy нужен --domain"

    local target="$CADDYFILE"
    if [ -f "$CADDYFILE" ] && ! grep -qF "$CADDY_MARKER" "$CADDYFILE"; then
        target="/etc/caddy/tgpwa.Caddyfile"
        log "предупреждение: $CADDYFILE занят, пишу $target"
        log "              подключите его через import в основной Caddyfile"
    fi

    write_file "$target" 0644 <<EOF
$CADDY_MARKER
{
	email ${EMAIL:-admin@$DOMAIN}
	admin off
}

$DOMAIN {
	tls {
		client_auth {
			mode require_and_verify
			trust_pool file $ETC/pki/client-ca.pem
		}
	}

	encode zstd gzip

	header {
		Strict-Transport-Security "max-age=31536000; includeSubDomains"
		X-Content-Type-Options "nosniff"
		X-Frame-Options "DENY"
		Referrer-Policy "no-referrer"
		-Server
		-X-Powered-By
	}

	handle /healthz {
		respond "ok" 200
	}

	reverse_proxy 127.0.0.1:8081 {
		flush_interval -1
		header_up X-Real-IP {remote_host}
		header_up X-Forwarded-Proto {scheme}
		transport http {
			read_timeout 1h
			write_timeout 1h
			dial_timeout 5s
		}
	}

	log {
		output file /var/log/caddy/tgpwa-access.log {
			roll_size 50MiB
			roll_keep 5
		}
		format json
	}
}
EOF

    if [ "$DRY_RUN" -eq 0 ]; then
        caddy validate --config "$target" >/dev/null 2>&1 || die "caddy validate: $target"
    fi
    run systemctl enable caddy
    run systemctl reload-or-restart caddy
}

start_service() {
    run systemctl enable tgpwa-server
    run systemctl restart tgpwa-server
}

configure_api_credentials() {
    if [ "$API_MODE" != "custom" ]; then
        log "api: режим default (ключи проекта из lease)"
        return
    fi
    if [ -z "$API_ID" ]; then
        die "custom-режим: нужен --api-id"
    fi
    if [ -z "$API_HASH" ] && [ -n "$API_HASH_FILE" ]; then
        [ -r "$API_HASH_FILE" ] || die "api-hash-file не читается: $API_HASH_FILE"
        API_HASH="$(tr -d '[:space:]' <"$API_HASH_FILE")"
        register_secret "$API_HASH"
    fi
    if [ -z "$API_HASH" ]; then
        die "custom-режим: нужен --api-hash или --api-hash-file"
    fi
    log "api: сохранение собственных ключей (api_id=$API_ID)"
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '+ %s --api-mode custom --api-id %s --api-hash - --api-credentials %s --license-state-key %s\n' \
            "$PREFIX/bin/tgpwa-server" "$API_ID" "$ETC/api_credentials.bin" \
            "$ETC/license_state.key"
        return
    fi
    [ -f "$ETC/license_state.key" ] || die "нет $ETC/license_state.key"
    printf '%s\n' "$API_HASH" | "$PREFIX/bin/tgpwa-server" --api-mode custom \
        --api-id "$API_ID" --api-hash - --api-credentials "$ETC/api_credentials.bin" \
        --license-state-key "$ETC/license_state.key" >/dev/null
    unset API_HASH
    log "api: ключи сохранены в $ETC/api_credentials.bin"
}

first_lease() {
    if [ -z "$LICENSE_URL" ] || [ -z "$TELEGRAM_ID" ] || [ -z "$PHONE_HASH" ]; then
        log "первый lease пропущен: нужны --license-url, --telegram-id, --phone-hash"
        log "и файлы $ETC/pki/instance.pem / instance.key"
        return
    fi
    if [ ! -f "$ETC/pki/instance.pem" ] || [ ! -f "$ETC/pki/instance.key" ]; then
        log "первый lease пропущен: нет instance.pem/instance.key"
        return
    fi
    local args=(
        --license-register "$TELEGRAM_ID:$PHONE_HASH"
        --license-url "$LICENSE_URL"
        --license-state "$VAR/license_state.bin"
        --license-state-key "$ETC/license_state.key"
        --license-cert "$ETC/pki/instance.pem"
        --license-cert-key "$ETC/pki/instance.key"
        --api-mode "$API_MODE"
    )
    if [ -n "$LICENSE_CA" ] && [ -f "$LICENSE_CA" ]; then
        args+=(--license-ca "$LICENSE_CA")
    fi
    if [ -n "$LICENSE_SPKI" ]; then
        args+=(--license-spki "$LICENSE_SPKI")
    fi
    if [ -n "$ROOT_PUBKEY" ]; then
        args+=(--license-root-pubkey "$ROOT_PUBKEY")
    fi
    log "первичный lease"
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '+ %s %s\n' "$PREFIX/bin/tgpwa-server" "${args[*]}"
    else
        "$PREFIX/bin/tgpwa-server" "${args[@]}" || log "предупреждение: lease не выполнен"
    fi
}

smoke_test() {
    log "smoke-test"
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '+ curl -fsS http://127.0.0.1:8081/healthz\n'
        return
    fi
    local i code=""
    for i in 1 2 3 4 5; do
        code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 \
            http://127.0.0.1:8081/healthz || true)"
        [ "$code" = "200" ] && break
        sleep 1
    done
    if [ "$code" = "200" ]; then
        log "healthz: 200"
    else
        log "предупреждение: healthz вернул ${code:-нет ответа}; см. journalctl -u tgpwa-server"
    fi
}

make_mobileconfig() {
    local p12="$ETC/pki/clients/$CLIENT_NAME.p12"
    [ -f "$p12" ] || return 0
    local out="$VAR/clients/$CLIENT_NAME.mobileconfig"
    local qr="$VAR/clients/$CLIENT_NAME.png"
    local tool
    tool="$(command -v tgpwa-mobileconfig || echo "$SOURCE_DIR/tools/tgpwa-mobileconfig")"
    log "профиль mTLS"
    if [ "$DRY_RUN" -eq 1 ]; then
        printf '+ %s --p12 %s --password *** --name %s --domain %s --ca %s --out %s --qr %s\n' \
            "$tool" "$p12" "$CLIENT_NAME" "${DOMAIN:-localhost}" \
            "$ETC/pki/client-ca.pem" "$out" "$qr"
        return
    fi
    "$tool" --p12 "$p12" --password "$P12_PASSWORD" --name "$CLIENT_NAME" \
        --domain "${DOMAIN:-localhost}" --ca "$ETC/pki/client-ca.pem" \
        --out "$out" --qr "$qr" || log "предупреждение: профиль не создан"
}

do_upgrade() {
    resolve_artifacts
    install_program
    run systemctl restart tgpwa-server
    log "обновление завершено"
    smoke_test
}

do_uninstall() {
    log "удаление TGPWA"
    run systemctl disable --now tgpwa-server 2>/dev/null || true
    run rm -f "$UNIT"
    run systemctl daemon-reload 2>/dev/null || true
    if [ -f "$CADDYFILE" ] && grep -qF "$CADDY_MARKER" "$CADDYFILE"; then
        run rm -f "$CADDYFILE"
        run systemctl reload-or-restart caddy 2>/dev/null || true
    fi
    run rm -f /etc/caddy/tgpwa.Caddyfile
    run rm -rf "$PREFIX"
    run rm -f /usr/local/bin/tgpwa-cert /usr/local/bin/tgpwa-mobileconfig /usr/local/bin/tgpwa-doctor
    log "программа удалена; данные сохранены: $VAR, $ETC"
}

summary() {
    cat <<EOF

Установка завершена.

  Домен:        https://${DOMAIN:-localhost}
  Режим api:    $API_MODE
  Конфиг:       $ETC/server.conf
  Данные:       $VAR
  Профиль mTLS: $VAR/clients/$CLIENT_NAME.mobileconfig
  QR:           $VAR/clients/$CLIENT_NAME.png
  Пароль P12:   $ETC/pki/clients/$CLIENT_NAME.password
  Пароль PWA:   $ETC/pwa-password

Проверка:  tgpwa-doctor
Логи:      journalctl -u tgpwa-server -f
Обновление: $PROG --upgrade --version <X.Y.Z>
EOF
}

main() {
    parse_args "$@"
    if [ -n "$SECRETS_FILE" ] && [ "${TGPWA_KEEP_SECRETS:-0}" != "1" ]; then
        trap 'rm -f "$SECRETS_FILE"' EXIT
    fi
    if [ "$DRY_RUN" -eq 0 ]; then
        mkdir -p "$(dirname "$LOG")" 2>/dev/null || true
    fi
    log "$PROG v$VERSION (dry-run=$DRY_RUN upgrade=$UPGRADE uninstall=$UNINSTALL)"
    step "init" "begin" "start"
    progress 1 "start"

    require_root
    step "root" "ok" "root"
    progress 3 "root"

    if [ "$UNINSTALL" -eq 1 ]; then
        step "uninstall" "begin" ""
        progress 10 "uninstall"
        do_uninstall
        step "uninstall" "ok" ""
        progress 100 "done"
        exit 0
    fi

    step "preflight" "begin" ""
    progress 5 "preflight"
    detect_distro
    preflight
    step "preflight" "ok" ""
    progress 10 "preflight"

    step "dependencies" "begin" ""
    progress 12 "dependencies"
    install_dependencies
    step "dependencies" "ok" ""
    progress 25 "dependencies"

    step "directories" "begin" ""
    progress 27 "directories"
    setup_user_and_dirs
    step "directories" "ok" ""
    progress 30 "directories"

    step "artifacts" "begin" ""
    progress 32 "artifacts"
    resolve_artifacts
    step "artifacts" "ok" ""
    progress 45 "artifacts"

    step "program" "begin" ""
    progress 47 "program"
    install_program
    step "program" "ok" ""
    progress 55 "program"

    if [ "$UPGRADE" -eq 1 ]; then
        step "upgrade" "begin" ""
        progress 60 "upgrade"
        do_upgrade
        step "upgrade" "ok" ""
        progress 100 "done"
        exit 0
    fi

    step "pki" "begin" ""
    progress 58 "pki"
    generate_pki
    step "pki" "ok" ""
    progress 65 "pki"

    step "config" "begin" ""
    progress 67 "config"
    write_config
    configure_api_credentials
    write_unit
    step "config" "ok" ""
    progress 72 "config"

    step "caddy" "begin" ""
    progress 74 "caddy"
    setup_caddy
    step "caddy" "ok" ""
    progress 80 "caddy"

    step "service" "begin" ""
    progress 82 "service"
    start_service
    step "service" "ok" ""
    progress 86 "service"

    step "lease" "begin" ""
    progress 88 "lease"
    first_lease
    step "lease" "ok" ""
    progress 92 "lease"

    step "smoke" "begin" ""
    progress 94 "smoke"
    smoke_test
    step "smoke" "ok" ""
    progress 96 "smoke"

    step "mobileconfig" "begin" ""
    progress 97 "mobileconfig"
    make_mobileconfig
    step "mobileconfig" "ok" ""
    progress 99 "mobileconfig"

    summary
    step "done" "ok" ""
    progress 100 "done"
}

main "$@"

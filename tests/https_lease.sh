#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
#
# Интеграционный тест HTTPS-транспорта клиента лицензий:
# генерирует CA/серверный/клиентский сертификаты, поднимает mTLS-сервер на
# Python и проверяет lease/heartbeat, пиннинг SPKI и отказ при чужом CA.
#
# Без openssl/python3 скрипт завершается с кодом 77 (ctest SKIP).

set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${TGPWA_LICENSE_HTTPS_TEST_BIN:-$REPO_DIR/build/bin/test_license_https}"
SERVER_BIN="${TGPWA_SERVER_BIN:-$REPO_DIR/build/bin/tgpwa-server}"
SERVER_PY="$REPO_DIR/tests/https_license_server.py"

if [ -n "${TGPWA_SKIP_HTTPS_TEST:-}" ]; then
    echo "license_https: skipped (TGPWA_SKIP_HTTPS_TEST)"
    exit 77
fi
for tool in openssl python3 sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "license_https: skipped (нет $tool)"
        exit 77
    }
done
if [ ! -x "$BIN" ] || [ ! -x "$SERVER_BIN" ]; then
    echo "license_https: нет $BIN или $SERVER_BIN" >&2
    exit 1
fi

WORK="$(mktemp -d)"
PID=""
cleanup() {
    local rc=$?
    if [ -n "$PID" ]; then
        kill "$PID" 2>/dev/null || true
        wait "$PID" 2>/dev/null || true
    fi
    if [ "$rc" -ne 0 ]; then
        echo "--- https_license_server.log ---" >&2
        tail -30 "$WORK/server.log" 2>/dev/null || true
        echo "--- requests.log ---" >&2
        cat "$WORK/requests.log" 2>/dev/null || true
    fi
    rm -rf "$WORK"
    exit "$rc"
}
trap cleanup EXIT

cd "$WORK"
quiet() { "$@" >/dev/null 2>&1; }

quiet openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt \
    -days 2 -subj "/CN=TGPWA Test CA"
quiet openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr \
    -subj "/CN=127.0.0.1"
quiet openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out server.crt -days 2 -extfile <(printf '%s\n' \
        'subjectAltName=IP:127.0.0.1' 'basicConstraints=CA:FALSE' \
        'keyUsage=digitalSignature,keyEncipherment' 'extendedKeyUsage=serverAuth')
quiet openssl req -newkey rsa:2048 -nodes -keyout client.key -out client.csr \
    -subj "/CN=tgpwa-instance"
quiet openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out client.crt -days 2 -extfile <(printf '%s\n' \
        'basicConstraints=CA:FALSE' 'keyUsage=digitalSignature' \
        'extendedKeyUsage=clientAuth')

CERT_HEX="$(openssl x509 -in client.crt -outform DER | sha256sum | awk '{print $1}')"
[ -n "$CERT_HEX" ] || { echo "license_https: не удалось вычислить отпечаток" >&2; exit 1; }

cat >lease.json <<'JSON'
{"protocol_version":1,"request_id":"22222222-2222-4222-8222-222222222222","ok":true,
 "server_id":"lic-eu-1","seq":1,"server_time":"2026-12-01T00:00:00Z","payload":{
 "instance_id":"11111111-1111-4111-8111-111111111111","status":"active",
 "trial_ends_at":"2027-01-01T00:00:00Z","paid_until":"2032-01-01T00:00:00Z",
 "grace_until":"2032-01-15T00:00:00Z",
 "api":{"api_id":1234567,"api_hash":"00112233445566778899aabbccddeeff","source":"system"}}}
JSON

PORT="$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)"

python3 "$SERVER_PY" "$PORT" server.crt server.key ca.crt lease.json requests.log \
    >server.log 2>&1 &
PID=$!

READY=0
for _ in $(seq 1 100); do
    if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then
        exec 3>&- || true
        READY=1
        break
    fi
    sleep 0.1
done
[ "$READY" = "1" ] || { echo "license_https: сервер не поднялся" >&2; exit 1; }

"$BIN" "https://127.0.0.1:$PORT" ca.crt client.crt client.key "$CERT_HEX"

REQUESTS="$(grep -c '"protocol_version":1' requests.log || true)"
[ "$REQUESTS" -ge 2 ] || { echo "license_https: ожидалось ≥2 запроса, получено $REQUESTS" >&2; exit 1; }

# CLI-путь: первичный register + lease и проверка сохранённого состояния.
head -c 32 /dev/urandom >state.key
PHONE_HASH="$(printf 'ab%.0s' $(seq 1 32))"
"$SERVER_BIN" --license-url "https://127.0.0.1:$PORT" --license-ca ca.crt \
    --license-cert client.crt --license-cert-key client.key \
    --license-state state.bin --license-state-key state.key \
    --license-register "123456789:$PHONE_HASH" >register.out 2>&1 || {
    cat register.out >&2
    echo "license_https: --license-register не удался" >&2
    exit 1
}
grep -q 'instance=11111111-1111-4111-8111-111111111111' register.out || {
    cat register.out >&2
    echo "license_https: неверный instance_id после register" >&2
    exit 1
}

"$SERVER_BIN" --license-state state.bin --license-state-key state.key --check-license \
    >check.out 2>&1 || { cat check.out >&2; echo "license_https: --check-license не удался" >&2; exit 1; }
grep -q 'mode=active' check.out || { cat check.out >&2; echo "license_https: режим не active" >&2; exit 1; }
grep -q 'api_id=1234567' check.out || { cat check.out >&2; echo "license_https: api_id не сохранён" >&2; exit 1; }

echo "license_https: ok"

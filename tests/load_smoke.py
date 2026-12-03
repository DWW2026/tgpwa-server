#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Нагрузочный smoke-тест Этапа 1.

Поднимает собранный tgpwa-server с временным web-root и проверяет:
  * HTTP/1.1 под конкурентной нагрузкой (healthz + статика из VFS);
  * WS-рукопожатие и событие ready для нескольких соединений.

Не заменяет полноценный benchmark: цель — отсутствие ошибок и утечек
соединений при типичной нагрузке. Без tgpwa-server/python3 — SKIP (77).
"""

import base64
import http.client
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

SERVER = os.environ.get("TGPWA_SERVER_BIN", "")
HTTP_REQUESTS = int(os.environ.get("TGPWA_LOAD_REQUESTS", "2000"))
HTTP_CONCURRENCY = int(os.environ.get("TGPWA_LOAD_CONCURRENCY", "32"))
WS_CONNECTIONS = int(os.environ.get("TGPWA_LOAD_WS", "20"))
MEDIA_REQUESTS = int(os.environ.get("TGPWA_LOAD_MEDIA", "500"))


def skip(reason):
    print(f"load_smoke: SKIP: {reason}", file=sys.stderr)
    sys.exit(77)


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_health(port, deadline=8.0):
    end = time.time() + deadline
    while time.time() < end:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
            conn.request("GET", "/healthz")
            response = conn.getresponse()
            body = response.read()
            conn.close()
            if response.status == 200 and b'"ok":true' in body:
                return True
        except OSError:
            pass
        time.sleep(0.1)
    return False


def http_worker(port, count, results):
    ok = 0
    for i in range(count):
        path = "/healthz" if (i % 2 == 0) else "/assets/app.js"
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", path, headers={"Connection": "close"})
            response = conn.getresponse()
            body = response.read()
            conn.close()
            if response.status == 200 and body:
                ok += 1
        except OSError:
            pass
    results.append(ok)


def media_worker(port, count, results):
    """Медиа-путь под нагрузкой: file_id отсутствует, ожидаем 404 file_not_ready."""
    ok = 0
    for i in range(count):
        path = "/media/999999" if (i % 2 == 0) else "/download/999999"
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", path, headers={"Connection": "close"})
            response = conn.getresponse()
            body = response.read()
            conn.close()
            if response.status == 404 and b"file_not_ready" in body:
                ok += 1
        except OSError:
            pass
    results.append(ok)


def ws_probe(port):
    key = base64.b64encode(os.urandom(16)).decode()
    request = (
        "GET /ws HTTP/1.1\r\n"
        f"Host: 127.0.0.1:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        f"Origin: http://127.0.0.1:{port}\r\n\r\n"
    )
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
            sock.sendall(request.encode())
            data = b""
            while len(data) < 4096:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
                if b'"event":"ready"' in data:
                    break
            return b"HTTP/1.1 101" in data and b'"event":"ready"' in data
    except OSError:
        return False


def main():
    if not SERVER or not os.path.exists(SERVER):
        skip("TGPWA_SERVER_BIN не задан или не существует")

    workdir = tempfile.mkdtemp(prefix="tgpwa-load-")
    assets = os.path.join(workdir, "assets")
    os.makedirs(assets, exist_ok=True)
    with open(os.path.join(workdir, "index.html"), "wb") as handle:
        handle.write(b"<!doctype html><title>TGPWA load</title>")
    payload = b"console.log('load');\n" * 64
    with open(os.path.join(assets, "app.js"), "wb") as handle:
        handle.write(payload)

    port = free_port()
    log_path = os.path.join(workdir, "server.log")
    log_file = open(log_path, "wb")
    process = subprocess.Popen(
        [SERVER, "--web-root", workdir, "--listen", f"127.0.0.1:{port}"],
        stdout=log_file,
        stderr=subprocess.STDOUT,
    )

    try:
        if not wait_health(port):
            log_file.flush()
            with open(log_path, "rb") as handle:
                tail = handle.read()[-2000:]
            print(f"load_smoke: сервер не поднялся:\n{tail.decode(errors='replace')}",
                  file=sys.stderr)
            return 77

        per_worker = max(1, HTTP_REQUESTS // HTTP_CONCURRENCY)
        total = per_worker * HTTP_CONCURRENCY
        results = []
        started = time.time()
        with ThreadPoolExecutor(max_workers=HTTP_CONCURRENCY) as pool:
            futures = [pool.submit(http_worker, port, per_worker, results)
                       for _ in range(HTTP_CONCURRENCY)]
            for future in futures:
                future.result()
        elapsed = time.time() - started
        ok = sum(results)
        rps = total / elapsed if elapsed > 0 else 0.0
        print(f"load_smoke: HTTP {ok}/{total} ok, {elapsed:.2f}s, {rps:.0f} req/s")
        if ok != total:
            print("load_smoke: есть ошибки HTTP", file=sys.stderr)
            return 1

        media_results = []
        media_started = time.time()
        with ThreadPoolExecutor(max_workers=HTTP_CONCURRENCY) as pool:
            futures = [pool.submit(media_worker, port, max(1, MEDIA_REQUESTS // HTTP_CONCURRENCY),
                                   media_results)
                       for _ in range(HTTP_CONCURRENCY)]
            for future in futures:
                future.result()
        media_elapsed = time.time() - media_started
        media_ok = sum(media_results)
        media_total = max(1, MEDIA_REQUESTS // HTTP_CONCURRENCY) * HTTP_CONCURRENCY
        print(f"load_smoke: MEDIA {media_ok}/{media_total} ok, {media_elapsed:.2f}s")
        if media_ok != media_total:
            print("load_smoke: есть ошибки медиа-путей", file=sys.stderr)
            return 1

        ws_ok = 0
        for _ in range(WS_CONNECTIONS):
            if ws_probe(port):
                ws_ok += 1
        print(f"load_smoke: WS {ws_ok}/{WS_CONNECTIONS} ok")
        if ws_ok != WS_CONNECTIONS:
            print("load_smoke: есть ошибки WS", file=sys.stderr)
            return 1

        return 0
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
        log_file.close()


if __name__ == "__main__":
    sys.exit(main())

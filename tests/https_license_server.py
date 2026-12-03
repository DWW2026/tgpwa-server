#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Минимальный mTLS-сервер для интеграционного теста клиента лицензий.

Аргументы: PORT CERT KEY CA RESPONSE REQUEST_LOG
Отвечает одним и тем же JSON на любой POST и пишет тела запросов в REQUEST_LOG.
"""
import http.server
import ssl
import sys


def main() -> int:
    if len(sys.argv) != 7:
        print("usage: https_license_server.py PORT CERT KEY CA RESPONSE REQUEST_LOG", file=sys.stderr)
        return 2
    port = int(sys.argv[1])
    cert, key, ca, response, request_log = sys.argv[2:7]
    with open(response, "rb") as f:
        body = f.read()

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            data = self.rfile.read(length)
            with open(request_log, "ab") as log:
                log.write(data + b"\n")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):  # noqa: A003
            pass

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    ctx.load_verify_locations(ca)
    ctx.verify_mode = ssl.CERT_REQUIRED

    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())

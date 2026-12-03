#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Обёртка: без python3 тест пропускается (код 77).
set -eu
if ! command -v python3 >/dev/null 2>&1; then
    echo "load_smoke: python3 не найден, SKIP" >&2
    exit 77
fi
exec python3 "$(dirname "$0")/load_smoke.py"

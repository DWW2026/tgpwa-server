# Desktop-инсталлятор пользовательского VPS

`tgpwa-install-server` — отдельное приложение на Go + Fyne для установки
C-сервера TGPWA на VPS пользователя по SSH. CLI-режим используется в CI и
для автоматизации, GUI — для обычного пользователя.

## Сборка

```sh
cd installer

# CLI без GUI (не требует X11/OpenGL)
go build -o bin/tgpwa-install-server ./cmd/tgpwa-install-server

# GUI (Linux)
sudo apt-get install -y libgl1-mesa-dev xorg-dev libxxf86vm-dev
go build -tags gui -o bin/tgpwa-install-server ./cmd/tgpwa-install-server
```

Архитектуры: `amd64` и `arm64` для Linux, Windows и macOS. В CI GUI
собирается на `ubuntu-24.04`, `ubuntu-24.04-arm`, `windows-latest`,
`macos-13` и `macos-14`.

## Быстрый старт (GUI)

```sh
./bin/tgpwa-install-server --gui
```

1. Вкладка «Подключение»: адрес VPS, порт, пользователь, ключ или пароль,
   при первом подключении подтвердите отпечаток host key.
2. Вкладка «Источник»: оставьте локальный каталог пустым, чтобы скачать
   подписанный релиз, либо укажите каталог с `tgpwa-server`, `web/`,
   `tools/`, `install/install-server.sh`.
3. Вкладка «Параметры»: домен, email, license URL, Telegram ID, phone_hash,
   режим `default`/`custom`, пароли PWA и PKCS#12.
4. Нажмите «Запустить». Прогресс и лог отображаются внизу окна.

## Быстрый старт (CLI)

```sh
./bin/tgpwa-install-server \
  --host 203.0.113.10 --user root \
  --key ~/.ssh/id_ed25519 --accept-host-key \
  --domain tg.example.com --email admin@example.com \
  --license-url https://lic.example.com:8443 \
  --telegram-id 123456789 --phone-hash '<hex>' \
  --local-dir /opt/src/tgpwa-server \
  --pwa-password-file /root/pwa.pass \
  --doctor
```

Установка из публичного релиза:

```sh
./bin/tgpwa-install-server \
  --host vps.example.com --user root --key ~/.ssh/id_ed25519 \
  --accept-host-key --domain tg.example.com --email admin@example.com \
  --version 0.1.0 \
  --minisign-pubkey /etc/tgpwa/minisign.pub \
  --license-url https://lic.example.com:8443 \
  --telegram-id 123456789 --phone-hash '<hex>'
```

## Источники артефактов

| Режим | Что используется |
|---|---|
| `--local-dir DIR` | локальная сборка или распакованный релиз: `tgpwa-server`, `web/`, `tools/`, `install/install-server.sh` |
| без `--local-dir` | `release.json` из GitHub Releases `DWW2026/tgpwa-server`, выбор `linux-amd64` или `linux-arm64` по `uname -m` на VPS |

Для релиза проверяются `sha256` и minisign-подпись `release.json`
(если задан `--minisign-pubkey`). Архитектура VPS определяется до скачивания.

## Секреты

- Пароли передаются только через файлы с правами `0600`
  (`--password-file`, `--key-passphrase-file`, `--pwa-password-file`,
  `--p12-password-file`, `--api-hash-file`) или через GUI-поля.
- На VPS создаётся временный каталог `/tmp/tgpwa-installer.XXXXXX`; файл
  секретов загружается с правами `0600`, установщик удаляет его через
  `trap` при выходе, каталог удаляется после завершения.
- Секреты маскируются в логе (`***`) и не попадают в argv.

## Флаги

| Флаг | Назначение |
|---|---|
| `--host`, `--port`, `--user` | SSH-подключение |
| `--key`, `--key-passphrase-file`, `--password-file`, `--agent` | аутентификация |
| `--host-key` / `--accept-host-key` | pinning или TOFU |
| `--local-dir`, `--version`, `--manifest-url`, `--minisign-pubkey` | источник |
| `--mode install\|upgrade\|uninstall` | действие |
| `--domain`, `--email`, `--license-url`, `--license-ca`, `--license-spki`, `--root-pubkey` | параметры инстанса |
| `--telegram-id`, `--phone-hash` | первый lease |
| `--api-mode`, `--api-id`, `--api-hash-file` | режим ключей |
| `--pwa-password-file`, `--p12-password-file`, `--client-name` | секреты и сертификат |
| `--no-caddy`, `--dry-run`, `--doctor`, `--log` | прочее |

## Тесты

```sh
cd installer
go test ./... -count=1
go vet ./...
go build -tags gui ./...   # требует X11/OpenGL на Linux
```

Проверяются: SSH-хелперы, выбор архитектуры, `release.json`, sha256,
minisign на чистом Go, парсер `TGPWA_STEP`/`TGPWA_PROGRESS`, маскирование
секретов, профили без секретов и валидаторы полей.

## Диагностика

- `host key mismatch` — сверьте отпечаток с `ssh-keyscan` и обновите профиль.
- `sudo без пароля недоступен` — настройте `NOPASSWD` для пользователя
  или используйте root.
- `нет файла tgpwa-server-linux-arm64` — проверьте, что релиз содержит
  нужную архитектуру.
- `mlock`/`systemd` ошибки на VPS — смотрите `/var/log/tgpwa-install.log`
  и `journalctl -u tgpwa-server`.

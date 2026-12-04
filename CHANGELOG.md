# Changelog

Формат: [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/), версионирование — SemVer.

## [0.1.5] - 2026-12-04

### Added
- UI smoke-тесты Fyne под `xvfb` (headless-автозавершение по
  `TGPWA_GUI_SMOKE`) и проверки, что секреты не попадают в лог, argv и
  сохранённые профили (`core/runner`, `core/profile`, `cmd`).
- Кросс-сборка мастеров под Windows `arm64` через llvm-mingw
  (`aarch64-w64-mingw32-clang`) на x64-раннере; запись `windows/arm64` в
  матрице релиза и проверка `PE machine = 0xAA64` в CI.

## [Unreleased]

### Changed
- Порт C-сервера по умолчанию изменён с `8080` на `8081` (`--listen`,
  `listen_port` в `server.conf`, Caddyfile, инсталлятор, `tgpwa-doctor`, README
  и документация). Существующие установки со старым `listen_port = 8080`
  продолжают работать: значение из конфига имеет приоритет над умолчанием.

### Added
- Desktop-инсталлятор `tgpwa-install-server` на Go + Fyne (CLI и GUI): SSH с
  pinning host key, выбор локальных или релизных артефактов, определение
  архитектуры VPS, SFTP-загрузка, потоковый лог, маскирование секретов.
- Go-модуль `installer/` (`github.com/DWW2026/tgpwa-server/installer`):
  `sshx`, `assets` (release.json, sha256, minisign на Go), `runner`,
  `steps` (маркеры прогресса), `profile` и `validate`; unit-тесты.
- `install-server.sh`: `--secrets-file`, `--non-interactive`,
  `--release-base`, `--release-sha256`, `TGPWA_ARTIFACT_DIR`, проверка
  архитектуры и маркеры `TGPWA_STEP`/`TGPWA_PROGRESS`.
- `release.yml`: сборка сервера под `linux-amd64`/`linux-arm64`, мастеров под
  Linux/Windows/macOS × amd64/arm64, `release.json` и minisign-подписи.
- Документация `docs/installers.md`.
- Каркас репозитория: CMake, `common/`, `server/`, `web/`, `docs/`, `deploy/`, `install/`, `tools/`, `tests/`.
- `common`: арена-аллокатор, логирование с tid и уровнями, base64/hex, sha256, constant-time compare,
  генератор случайных байт, защита от path traversal.
- Спецификации: `docs/protocol-license.md`, `docs/protocol-app.md`, `docs/dr.md`,
  `docs/licensing.md`, `docs/security.md`.
- Тесты `common` (строки, u64, hex, base64, sha256, path guard, арена).
- Юридические файлы: AGPL-3.0-only, `TRADEMARK.md`, `SECURITY.md`, `NOTICE`, `DCO`.
- Клиент сервера лицензий (`tgpwa_license_client`): `register`/`lease`/`heartbeat`/`import`,
  проверка квитанций и root-подписи emergency-списка, anti-rollback по версии, режимы
  `active`/`grace`/`readonly`, бандл PWA в mlock-памяти с проверкой `sha256`.
- Зашифрованный `license_state.bin` (AES-256-GCM, атомарная запись, права 0600), CLI
  `--license-register` (первичный register + lease) и `--check-license`; при старте
  сервер обновляет аренду по HTTPS+mTLS.
- HTTPS-транспорт лицензий (OpenSSL, TLS 1.2+, mTLS, пиннинг SPKI) и интеграционный
  тест `license_https` против локального mTLS-сервера.
- Тесты `license_client` и `license_https`.
- HTTP/1.1 + WebSocket сервер на epoll (`tgpwa_server_core`): keep-alive и pipelining,
  лимиты заголовков/тела, статика PWA из in-memory VFS с ETag/304, gzip-вариантами,
  security-заголовками и CSP; `/healthz`, `/api/session`, WS-рукопожатие с проверкой
  Origin, ping/pong и закрытием; `tg_vfs_load_dir` и fail-closed `mlock`.
- Флаги `--listen`, `--web-root`, `--origin`; тест `httpd`.
- TDLib-воркер (`tg_tdlib_worker`): отдельный поток, MPSC-очереди запросов/ответов,
  `eventfd` для epoll, отбрасывание переполнения с счётчиком `dropped`.
- JSON-роутер (`tg_tdlib_router`): allowlist методов из `docs/protocol-app.md`,
  лимиты классов login/send/join/search, сборка `@type`/`@extra` из `method`/`params`,
  обёртка ответов в `{id,ok,result|error}` и событий в `{event,data}`; лёгкий
  сканер верхнего уровня без лимита 256 JSON-узлов.
- Интеграция WS → роутер → воркер → WS (события broadcast), тесты
  `tdlib_router`, `tdlib_worker` и сценарий с mock-бэкендом в `httpd`.
- Авторизация TDLib (`tg_auth`): состояния `authorizationState*` → `authState`,
  автоматический `setTdlibParameters` при `waitTdlibParameters` (api_id/api_hash
  из лицензии), допуск методов только в соответствующем состоянии
  (`409 invalid_state`), `getAuthorizationState` всегда доступен.
- Отпечаток устройства: разбор `User-Agent` (Android/iOS/Windows/macOS/Linux),
  sha256 от модели/ОС/версии приложения, `session.json` (0600, атомарная запись,
  проверка магии/прав/отпечатка при загрузке), CLI `--session`.
- Тест `auth` и расширенный `httpd` (authState, 409 invalid_state, User-Agent).
- Корреляция ответов WS: таблица `id → соединение` (`tg_ws_pending`, TTL 60 с,
  вытеснение старейших, очистка при закрытии соединения); ответ с `@extra`
  уходит инициатору, события (`updateNewMessage` и др.) — broadcast.
- Realtime-сценарий в `httpd`: `updateNewMessage` доставляется клиенту, тесты
  `ws_pending` и `tg_tdlib_router_response_id`.
- Минимальный PWA-интерфейс в `web/` без сборки: авторизация Telegram
  (телефон/код/2FA), список чатов, окно переписки, отправка текста и realtime-
  обновления; `manifest.webmanifest`, service worker (только статика), SVG-иконка.
- Ошибки до вызова TDLib адресуются `id` запроса (`tg_tdlib_router_request_id`),
  клиент показывает понятные сообщения вместо таймаута.
- Установщик `install/install-server.sh`: preflight, зависимости, пользователь и
  каталоги, бинарь+PWA из локального каталога или релиза с проверкой sha256,
  PKI, конфиг, systemd, Caddy mTLS, первый lease, smoke-test, mobileconfig+QR;
  флаги `--dry-run`, `--upgrade`, `--uninstall`, `--answer-file`, `--version`,
  `--no-caddy`, `--offline`, `--source-dir`.
- `tools/tgpwa-cert` (серверный/клиентский CA, mTLS-сертификаты, PKCS#12),
  `tools/tgpwa-mobileconfig` (профиль iOS/Android + QR), `tools/tgpwa-doctor`
  (диагностика бинаря, прав, TDLib, сервисов, лицензии, сертификатов).
- Чтение `/etc/tgpwa/server.conf` в `tgpwa-server` (`listen_host`, `listen_port`,
  `web_root`, `origin`, `session`, секция `[license]`); CLI-флаги приоритетнее.
- `deploy/user/README.md` — ручная установка и настройка mTLS через Caddy.
- Сквозной тест `integration` с mock TDLib: телефон → код → 2FA → ready →
  getChats/getChat/getChatHistory/sendMessage → updateNewMessage, проверка
  корреляции `id` и отказа allowlist до TDLib.
- Загрузчик libtdjson через `dlopen` (`tg_tdlib_dl`): явный путь `--tdlib-path`,
  `TGPWA_TDJSON_PATH`, затем системный поиск; backend `send`/`receive`/`execute`,
  лог-колбэк TDLib в общий лог (`TGPWA_TDLOG_VERBOSITY`). Сервер больше не
  линкуется с TDLib: без библиотеки работает и отвечает `503 tdlib_not_ready`;
  тест `tdlib_dl` на фейковой `.so`.
- Собственные `api_id`/`api_hash` (`api_credentials.bin`: AES-256-GCM, AAD
  `tgpwa-api-credentials-v1`, права 0600, атомарная запись) и режимы
  `default`/`custom`: `--api-mode`, `--api-id`, `--api-hash -` (stdin),
  `--api-credentials`, `--check-api`, секция `[api]` в конфиге. В custom-режиме
  ключи lease игнорируются и не перезаписываются, лимиты роутера снимаются;
  `api_mode` передаётся в register и сохраняется в зашифрованном состоянии.
  Установщик: `--api-id`, `--api-hash-file`, `--api-mode`. Тест
  `api_credentials`.
- Нагрузочный smoke `load_smoke` (Python): 2000 HTTP-запросов при concurrency 32
  и 20 WS-рукопожатий против собранного сервера; SKIP 77 без python3.
- CI: проверка синтаксиса JS/манифеста PWA и shell-скриптов вместо npm-сборки.
- Медиа-слой (`media.c`): реестр `file_id → путь` из `updateFile`/`file`,
  проверка пути через `realpath()` под `files_directory`, MIME по сигнатуре
  файла, разбор `Range` (`start-end`, `start-`, `-suffix`) с `206`/`416`.
- Эндпоинты `GET /media/<file_id>` (inline только для whitelist MIME) и
  `GET /download/<file_id>` (attachment/octet-stream), отдача через `sendfile()`;
  файл ещё не скачан — `404 file_not_ready`.
- PWA: отображение фото, видео, голосовых/аудио и документов; `downloadFile`
  по требованию, ожидание `updateFile`, ссылки на `/download`; service worker
  явно не кэширует `/media/*` и `/download/*`.
- Тест `media`: реестр и вытеснение записей, защита корня, MIME, Range,
  `200`/`206`/`415`/`416`/`404`, `HEAD` и `Content-Disposition`.
- Web Push (`push.c`): VAPID-ключ P-256, ES256 JWT, шифрование `aes128gcm`
  (RFC 8291/8188), хранилище подписок в RAM, фоновый поток отправки и очередь;
  endpoint обязан быть HTTPS DNS-именем на 443 (защита от SSRF).
- Эндпоинты `GET /api/push/vapid`, `POST /api/push/subscribe` и
  `POST /api/push/unsubscribe`; push для входящих `messageText` только при
  отсутствии активных WS-соединений.
- PWA: кнопка подписки на уведомления, переподписка при смене VAPID-ключа,
  обработчики `push`/`notificationclick` в service worker.
- Флаги `--push-key`/`--push-subject` и секция `[push]`; инсталлятор создаёт
  `push-vapid.key` (0600).
- Тест `push`: VAPID JWT, encrypt/decrypt roundtrip, подписки и HTTP-эндпоинты.
- PWA lock screen: PIN 4–8 цифр (SHA-256 с солью в `localStorage`), блокировка
  при сворачивании и через 5 минут бездействия, размытие контента под
  оверлеем, опциональный вход по WebAuthn; кнопка 🔓/🔒 в шапке.
- Офлайн-баннер при потере сети и явное исключение `/media/*`, `/download/*`
  из service worker.
- Этап 3, PWA: пометка удалённых сообщений заглушкой вместо удаления из ленты,
  стелс-чтение с ручной кнопкой ✓, папки чатов (`getChatFolders` +
  `getChatFolder`), быстрые ответы, панель настроек и экспорт
  `tgpwa-settings.json` без PIN и ключей.
- Модуль `web/assets/settings.js` с чистыми функциями настроек и Node-тесты
  `tests/web`; `getChatFolder` добавлен в allowlist роутера.
- Экран оплаты PWA: `web/billing.json`, модуль `web/assets/billing.js`
  (валидация тарифов, https-ссылка провайдера, подстановка `instance_id` и
  `months`), статус лицензии из `/api/session`; `/api/session` теперь отдаёт
  `trial_ends_at` и `instance_id`. Тесты `tests/web/billing.test.mjs`.
- История платежей в PWA: `GET /api/billing/history` проксирует mTLS-запрос
  `POST /v1/payments/history` к серверу лицензий; клиент лицензий получил
  `tg_license_payments_history`, экран оплаты показывает последние платежи.
  Тест истории добавлен в `test_payments` (PG).
- Fuzz-smoke HTTP/WS-парсеров (`tests/test_fuzz.c`, тест `fuzz_smoke`),
  valgrind-job в CI для `auth`/`license_client`/`media`/`httpd`/`fuzz_smoke`
  и медиа-нагрузка в `load_smoke` (500 запросов к `/media`/`/download`).
- Релизный workflow `.github/workflows/release.yml`: пакеты, `sha256sums.txt`,
  CycloneDX SBOM, опциональная minisign-подпись; проверка `protocol_version`
  при релизе. Инсталлятор проверяет `.minisig` при заданном
  `TGPWA_MINISIGN_PUBKEY`.
- Шаг `Проверка состава пакетов` в `release.yml`: распаковка обоих архивов,
  отказ при наличии ключей, `.env`, `license_state.bin`, `session.json`, БД,
  дампов, логов и `node_modules`, проверка обязательных файлов сервера и PWA
  и того, что бинарник — исполняемый ELF64.
- `release.yml` перед сборкой пакетов прогоняет `node --check` и
  `node --test tests/web`; `web/package.json` исключён из релизного архива.
- PNG-иконки 192/512 и `apple-touch-icon` 180 для установки PWA на iOS/Android;
  manifest и `index.html` ссылаются на них.
- Тест транспорта истории платежей в `test_license_client` (успех, малый буфер,
  `instance_not_found`, `NULL`).
- Клиент лицензий отклоняет ответы с `protocol_version != 1`.

### Fixed
- `sw.js`: обработчики `push` и `notificationclick` вынесены на верхний уровень
  (раньше были недостижимы внутри `fetch`), `settings.js` добавлен в precache,
  версия кэша поднята до `tgpwa-static-v2`.
- `sw.js`: в precache добавлены `billing.js`, `billing.json` и PNG-иконки
  (без них офлайн-запуск падал на статическом импорте), кэш — `tgpwa-static-v3`.
- `Cache-Control: immutable` больше не выдаётся нехэшированным `/assets/*`:
  `app.js` и `app.css` отдаются с `no-cache` + `ETag`, иначе обновление PWA
  не доезжало до браузера. `immutable` остаётся только для `name.<8+ hex>.js`.
- `push`: нехватка памяти под снимок подписок больше не теряется молча —
  пишется предупреждение, воркер продолжает работу.
- Caddy больше не сжимает `/media/*` и `/download/*` (`encode` с matcher),
  чтобы не мешать `Range`/`206` и не тратить CPU на уже сжатые форматы.
- `build-asan/` добавлен в `.gitignore` обоих репозиториев.

### Security
- Пределы безопасности зафиксированы в коде: 8 КБ заголовки, 64 КБ WS-фрейм, 512 байт путь.
- Проведён аудит выделения памяти: все 55 вызовов `malloc`/`calloc`/`realloc`/`strdup`
  в `common/`, `server/`, `licensesrv/` и `tools/` проверяют результат на `NULL`.
- CI: job `sanitize` сервера лицензий получил PostgreSQL (PG-код под ASan/UBSan),
  шаг проверки submodule действительно требует тег, SPDX-проверка расширена
  на JS/sh/tools и `licensesrv`.

# TGPWA — сервер инстанса

Персональный Telegram-клиент в виде PWA. C-сервер авторизуется в Telegram от имени личного аккаунта
через официальную библиотеку **TDLib** (нативный C JSON API) и отдаёт браузеру веб-интерфейс
по WebSocket, не записывая ассеты PWA на диск.

- Язык: **C17**, Linux (`epoll`, `eventfd`, `timerfd`, `sendfile`, `mlock`).
- HTTP/WS-сервер: собственный, без сторонних фреймворков.
- Ассеты PWA: только в RAM (in-memory VFS), горячее обновление через `atomic_store` + `ref_count`.
- Транспорт до браузера: HTTPS/WSS через Caddy с обязательным mTLS.
- Лицензия: **AGPL-3.0-only** (см. [`LICENSE`](LICENSE)).

## Из чего состоит

| Компонент | Назначение |
|---|---|
| `common/` | арена-аллокатор, логи, конфиг, crypto, ring buffer, HTTP-парсер, WS-фреймер, VFS, rate limiter, шаблоны |
| `server/` | C-сервер инстанса: epoll-цикл, TDLib worker, JSON-роутер, медиа, Web Push, клиент лицензий |
| `web/` | PWA без сборки: ES-модуль, DOM API, manifest, service worker (только статика) |
| `deploy/user/` | Caddyfile, systemd unit, README по ручной установке |
| `install/` | `install-server.sh` — установка на VPS пользователя |
| `tools/` | `tgpwa-cert`, `tgpwa-mobileconfig`, `tgpwa-doctor` |
| `docs/` | спецификации протоколов, security model, self-hosting |
| `tests/` | unit, integration, fuzz, нагрузочные |

## Сборка

Зависимости: `cmake >= 3.20`, компилятор с C17, `libtdjson` (TDLib), `libssl`, `zlib`, `yyjson`,
`libpq` не нужен (это сервер инстанса), `pkg-config`.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

Проверка сохранённого состояния лицензии (файл создаёт инсталлятор после первого `lease`):

```sh
tgpwa-server --license-state /var/lib/tgpwa/license_state.bin \
  --license-state-key /etc/tgpwa/license-state.key --check-license
```

При старте аренда обновляется по HTTPS+mTLS, если заданы `--license-url`, `--license-cert`,
`--license-cert-key`, `--license-state`, `--license-state-key` (и опционально `--license-ca`,
`--license-spki`, `--license-root-pubkey`). Первичная регистрация и первый lease:

```sh
tgpwa-server --license-url https://lic.example.com:8443 --license-ca /etc/tgpwa/license-ca.pem \
  --license-cert /etc/tgpwa/client.crt --license-cert-key /etc/tgpwa/client.key \
  --license-state /var/lib/tgpwa/license_state.bin \
  --license-state-key /etc/tgpwa/license-state.key \
  --license-register '123456789:<sha256(phone+e164)>'
```

Вывод: `mode` (`active`/`grace`/`readonly`/`unknown`), `status`, `paid_until`, `grace_until`,
версия emergency-списка и `api_id`. `api_hash` не печатается; код возврата `2` — режим
`readonly` (grace истёк, сервер обязан блокировать отправку). Подробности формата и
проверки подписей — в [`docs/licensing.md`](docs/licensing.md).

## HTTP/WS-сервер

Статика PWA грузится в память при старте и отдаётся из VFS (на диск во время
работы ничего не пишется):

```sh
tgpwa-server --web-root /opt/tgpwa/web --listen 127.0.0.1:8081 \
  --origin https://tg.example.com
```

- один epoll-цикл: listener, `timerfd` (keep-alive 60 с, WS ping 30 с), соединения;
- HTTP/1.1 keep-alive и pipelining, лимит заголовков 8 КБ, тело запроса ≤ 12 КБ;
- `GET /` → `/index.html`, `ETag` (sha256) + `If-None-Match` → `304`,
  `Cache-Control: no-cache` для HTML и нехэшированных `/assets/*`; `immutable`
  выдаётся только для версионированных имён вида `name.<8+ hex>.js|css`;
- gzip-вариант (`<path>.gz`) при `Accept-Encoding: gzip`, `Vary: Accept-Encoding`;
- security-заголовки: `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, CSP;
- `GET /healthz`, `GET /api/session` (статус лицензии, сроки `paid_until`/
  `trial_ends_at`/`grace_until`, `instance_id` и версия бандла);
- Web Push: `GET /api/push/vapid` (публичный VAPID-ключ), `POST /api/push/subscribe`
  и `POST /api/push/unsubscribe`; подписки браузеров хранятся в RAM, отправка
  идёт в фоновом потоке (`VAPID ES256` + `aes128gcm` по RFC 8291/8188), только
  для входящих текстовых сообщений и только когда нет активных WS-соединений;
- VAPID-ключ задаётся `--push-key` (32 сырых байта P-256, 0600) или `[push] key`
  в конфиге; без ключа используется временный, подписки переживут только до
  рестарта;
- `GET /media/<file_id>` — файл из кэша TDLib, MIME определяется по сигнатуре и
  только из whitelist (`video/mp4`, `video/webm`, `audio/ogg`, `audio/mpeg`,
  `audio/mp4`, `audio/flac`, `image/jpeg`, `image/png`, `image/webp`, `image/gif`),
  иначе `415`;
  `Content-Disposition: inline`, `Accept-Ranges: bytes`;
- `GET /download/<file_id>` — всегда `application/octet-stream` и
  `Content-Disposition: attachment`; путь принимается только после `realpath()`
  под `files_directory` TDLib, отдача через `sendfile()`;
- `Range: bytes=start-end`, `bytes=start-` и `bytes=-suffix` → `206` +
  `Content-Range`; несколько диапазонов или выход за границы → `416`;
  файл ещё не скачан → `404 file_not_ready`;
- реестр `file_id → путь` обновляется из `updateFile`/`file`, поэтому запрос
  медиа не блокирует epoll-поток обращением к TDLib;
- `GET /ws`: проверка `Upgrade`/`Version 13`/`Sec-WebSocket-Key` и точного `Origin`,
  `101` + `Sec-WebSocket-Accept`, событие `ready`, ping/pong, close;
- текстовые WS-сообщения проходят JSON-роутер TDLib: allowlist методов, лимиты
  `login` (2/5 мин и 5/сутки), `send` (30/мин), `search` (1/5 с), запрет подмены
  `@extra`; запрос разворачивается в `{"@type":...,"@extra":...}` и уходит в
  TDLib-поток через MPSC-очередь, ответы и события возвращаются в epoll через
  `eventfd`; без бэкенда — `503 tdlib_not_ready`;
- авторизация TDLib: `updateAuthorizationState` транслируется как `authState`,
  `waitTdlibParameters` автоматически получает `setTdlibParameters` с
  `api_id`/`api_hash` из лицензии; методы авторизации разрешены только в своём
  состоянии (иначе `409 invalid_state`); отпечаток устройства хранится в
  `session.json` (0600, атомарная запись), при первом запуске определяется по
  `User-Agent` и больше не меняется;
- корреляция ответов: `id` запроса регистрируется до отправки в TDLib, ответ с
  этим `@extra` уходит только инициатору (TTL 60 с, очистка при закрытии
  соединения), события `updateNewMessage`/`updateChatPosition` и др. —
  broadcast всем WS-соединениям;
- `POST /api/login` — пароль → cookie-сессия `sid` (`HttpOnly; Secure;
  SameSite=Strict`, TTL 7 дней), `POST /api/logout` отзывает сессию; пароль
  читается из `--password-file` и хранится в RAM только как scrypt-хеш, без
  файла аутентификация отключена с предупреждением в логе;
- `GET /ws` требует валидную cookie-сессию (иначе `403`), rate limit логина —
  5 попыток / 5 минут на IP (`429` + `Retry-After`);
- `--web-root` обязателен для раздачи PWA; при ошибке `mlock` сервер не стартует
  (fail-closed).

## PWA-интерфейс

`web/` — минимальный клиент без сборщика и зависимостей: `index.html`,
`assets/app.js` (ES-модуль), `assets/app.css`, `manifest.webmanifest`, `sw.js`,
`icons/icon.svg`. Service worker кэширует только статику (`/assets/`, `/icons/`),
не трогая `/ws`, `/api/*`, `/media/*` и `/download/*`.

```sh
head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' > /etc/tgpwa/pwa-password
chmod 600 /etc/tgpwa/pwa-password

tgpwa-server --web-root web --listen 127.0.0.1:8081 --origin https://tg.example.com \
  --password-file /etc/tgpwa/pwa-password
```

Экраны:
- авторизация Telegram: телефон → код → пароль 2FA; состояния приходят как
  `authState`, ошибки сервера показываются на форме;
- список чатов (`getChats` + `getChat`), сортировка по последнему сообщению,
  непрочитанные, превью;
- переписка: `getChatHistory`, `sendMessage`, `viewMessages`, realtime
  `updateNewMessage`/`updateMessageContent`/`updateDeleteMessages`/
  `updateChatLastMessage`/`updateChatReadInbox`;
- медиа: фото, видео, голосовые и аудио, документы; клиент вызывает
  `downloadFile`, ждёт `updateFile` и затем запрашивает `/media/<file_id>`,
  документы скачиваются через `/download/<file_id>`;
- уведомления: кнопка 🔕/🔔 подписывается на Web Push, `sw.js` показывает
  уведомление и фокусирует открытое окно по клику; при смене VAPID-ключа
  подписка пересоздаётся;
- локальная блокировка: кнопка 🔓/🔒 задаёт PIN (4–8 цифр, SHA-256 с солью в
  `localStorage`), экран блокируется при сворачивании и через 5 минут
  бездействия; контент под оверлеем размывается, поддерживается вход по
  WebAuthn, если платформа его умеет;
- папки чатов: вкладки из `getChatFolders`/`getChatFolder`, фильтрация списка
  по `included_chat_ids`; папка без доступного списка не скрывает чаты;
- пометка удалённых сообщений: `updateDeleteMessages` оставляет в ленте
  заглушку «Сообщение удалено» (отключается в настройках);
- стелс-чтение: `viewMessages` не отправляется автоматически, прочитанное
  отмечается кнопкой ✓; настройка хранится только в браузере;
- быстрые ответы: шаблоны из настроек вставляются в поле ввода кнопкой ⚡;
- настройки (⚙) и экспорт `tgpwa-settings.json` без PIN и ключей;
- экран оплаты (💳): статус лицензии и сроки из `/api/session`, тарифы из
  `web/billing.json`, кнопка перехода к провайдеру с подстановкой
  `instance_id` и `months`; при пустом `provider.url` экран явно сообщает,
  что оплата не настроена; история платежей приходит через
  `/api/billing/history` с сервера лицензий;
- офлайн-баннер при потере сети; service worker по-прежнему кэширует только
  статику и не трогает API, медиа и WebSocket;
- адаптивная вёрстка: на узком экране список и чат переключаются кнопкой «‹».

## Установка на VPS

```sh
curl -fsSL https://get.example.com/install-server.sh -o install.sh
less install.sh            # прочитать перед запуском
sha256sum -c sha256sums.txt
sudo bash install.sh --domain tg.example.com --email admin@example.com \
  --license-url https://lic.example.com:8443 \
  --telegram-id 123456789 --phone-hash '<hex>'
```

Установщик (`install/install-server.sh`, флаги `--dry-run`, `--upgrade`,
`--uninstall`, `--answer-file`, `--version`, `--no-caddy`, `--offline`,
`--source-dir`) выполняет:

1. preflight: root, systemd, архитектура, дистрибутив, место, DNS, порты;
2. зависимости: `curl`, `openssl`, `zlib`, `qrencode`, `caddy`, проверка `libtdjson`;
3. пользователь `tgpwa` и каталоги `/opt/tgpwa`, `/etc/tgpwa` (0700), `/var/lib/tgpwa` (0700);
4. бинарь и PWA из `bin/`+`web/` либо из релиза с проверкой `sha256`;
5. PKI: серверный и клиентский CA, серверный сертификат, клиентский mTLS-сертификат
   и PKCS#12 (`tools/tgpwa-cert`);
6. `server.conf`, systemd unit с `LimitMEMLOCK=infinity` и изоляцией;
7. Caddy: HTTPS + `client_auth require_and_verify` с `client-ca.pem`;
8. первый `lease` (если переданы `--license-url`, `--telegram-id`, `--phone-hash`
   и есть `instance.pem`/`instance.key`);
9. smoke-test `/healthz`, `.mobileconfig` и QR для iOS/Android.

Конфиг `/etc/tgpwa/server.conf` — `key = value` с секциями (`listen_host`,
`listen_port`, `web_root`, `origin`, `session`, `[license] url/state/state_key/
cert/cert_key/ca/spki/root_pubkey`); CLI-флаги имеют приоритет.

Диагностика: `tgpwa-doctor` (бинарь, права, TDLib, systemd, Caddy, healthz,
лицензия, сроки сертификатов). Профиль mTLS: `tools/tgpwa-mobileconfig`.

## Тесты

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo -DTGPWA_WERROR=ON
cmake --build build --parallel
ctest --test-dir build --output-on-failure

# Node-тесты PWA (ES-модули без сборки)
node --check web/assets/app.js && node --check web/assets/settings.js \
  && node --check web/assets/billing.js && node --check web/sw.js
node --test tests/web

# ASan/UBSan
cmake -S . -B build-asan -DCMAKE_BUILD_TYPE=Debug -DTGPWA_SANITIZE=ON
cmake --build build-asan --parallel
ctest --test-dir build-asan --output-on-failure
```

| Тест | Что проверяет |
|---|---|
| `common`, `http`, `ws`, `vfs`, `json`, `ratelimit`, `template`, `runtime` | базовые модули `common/` |
| `license_client`, `license_https` | лицензионный клиент и mTLS-транспорт (локальный HTTPS-сервер) |
| `httpd` | HTTP/1.1, статика VFS, ETag/304, WS, authState, 409, realtime |
| `media` | реестр `file_id → путь`, защита `files_directory`, MIME по сигнатуре, Range/206/416, `/media` и `/download`, sendfile |
| `push` | VAPID JWT ES256, aes128gcm encrypt/decrypt roundtrip, подписки, `/api/push/vapid` и `subscribe` |
| `web` (Node, `node --test tests/web`) | настройки Этапа 3: нормализация, быстрые ответы, экспорт, пометка удалённых, фильтр папок, тарифы и история платежей |
| `tdlib_router`, `tdlib_worker`, `auth`, `ws_pending` | allowlist/лимиты (включая `getChatFolder`), очередь TDLib, авторизация, корреляция ответов |
| `integration` | сквозной Этап 1 с mock TDLib: телефон → код → 2FA → ready → чаты → история → отправка → realtime |
| `fuzz_smoke` | детерминированный fuzz HTTP/WS-парсеров: случайные и мутированные входы под ASan/UBSan |
| `load_smoke` | 2000 HTTP-запросов, 500 запросов к `/media`/`/download` и 20 WS-рукопожатий при concurrency 32 |

## Релизы

Пуш тега `vX.Y.Z` запускает [`release.yml`](.github/workflows/release.yml):
сборка с `-Werror`, тесты, проверка `protocol_version`, пакеты
`tgpwa-server-linux-x86_64.tar.gz` и `tgpwa-web-<version>.tar.gz`,
`sha256sums.txt`, CycloneDX SBOM и подпись minisign (если задан секрет
`MINISIGN_SECRET_KEY`). Инсталлятор проверяет `sha256sums.txt.minisig`,
когда задан `TGPWA_MINISIGN_PUBKEY` и установлен `minisign`.

## Документация

- [`docs/protocol-app.md`](docs/protocol-app.md) — HTTP/WS-протокол PWA ↔ C-сервер, VFS-бандл.
- [`docs/protocol-license.md`](docs/protocol-license.md) — протокол C-сервер ↔ сервер лицензий.
- [`docs/dr.md`](docs/dr.md) — отказоустойчивость, миграция на аварийный сервер лицензий.
- [`docs/licensing.md`](docs/licensing.md) — политика лицензирования и распространения бандла.
- [`docs/security.md`](docs/security.md) — модель безопасности.

## Принципы

1. Секреты (`api_id`, `api_hash`, cookie-ключи) живут только в RAM и `mlock`; на диск не попадают.
2. Любой ввод от браузера проходит allowlist-фильтр TDLib-методов и rate limiter.
3. Ошибка `mlock`, невалидная подпись бандла или истёкшая лицензия — fail-closed, а не «работаем как-нибудь».
4. Никаких сторонних CDN и inline-скриптов: строгий CSP, `nosniff`, `X-Frame-Options: DENY`.

## Участие

Вклад принимается под DCO (см. [`DCO`](DCO)), без CLA. Перед PR: `clang-format`, `ctest`, `make lint`.
Уязвимости — приватно, по [`SECURITY.md`](SECURITY.md). Использование имени и логотипа — по [`TRADEMARK.md`](TRADEMARK.md).

# Протокол: PWA ↔ C-сервер

## 1. Транспорт

- HTTP/1.1 поверх TLS 1.3, TLS-терминация и mTLS — на Caddy, C-сервер слушает `127.0.0.1:8081`.
- Требуется клиентский сертификат (профиль `.mobileconfig` на iOS, системный импорт на Android).
- WebSocket: `GET /ws` с `Upgrade: websocket`, тот же Origin и та же cookie-сессия.

## 2. Общие правила

- Лимит заголовков: **8 КБ**; при превышении без `\r\n\r\n` соединение закрывается без ответа.
- Путь обязан проходить `tg_path_is_safe()`: абсолютный, без `..`, `//`, `%`, `?`, `#`, `\`, управляющих байт.
  Нарушение → `400` и закрытие.
- Таймауты: приём заголовков 10 с, idle keep-alive 30 с, WS-фрейм 60 с.
- Ответы содержат: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
- `Content-Security-Policy: default-src 'self'; img-src 'self' data:; media-src 'self'; connect-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'` (`'self'` покрывает и `wss://` того же origin).

## 3. Аутентификация приложения

### `POST /api/login`

```json
{ "password": "…" }
```

Успех: `204 No Content` + `Set-Cookie: sid=<32 байта base64url>; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=604800`.
Неудача: `401` с `{"error":"bad_credentials"}`; rate limit 5 попыток / 5 минут на IP, затем `429` + `Retry-After`.

Пароль задаётся файлом `--password-file` (0600) и хранится в памяти сервера только
как scrypt-хеш с солью. Если файл не задан, аутентификация PWA отключена
(режим отладки, в лог пишется предупреждение). Токен сессии — 32 случайных байта
в base64url без паддинга; сессии живут в RAM с абсолютным TTL 7 дней.

### `POST /api/logout`

Удаляет сессию и `Set-Cookie` с `Max-Age=0`.

### `GET /api/session`

```json
{ "authenticated": true, "tdlib_state": "authorizationStateReady", "bundle_version": "1.4.2",
  "license": { "status": "active", "paid_until": "2027-03-01T00:00:00Z", "grace_until": null,
               "trial_ends_at": "2026-01-15T00:00:00Z",
               "instance_id": "5f0c...uuid" },
  "official_build": true }
```

### Web Push

| Эндпоинт | Назначение |
|---|---|
| `GET /api/push/vapid` | публичный VAPID-ключ P-256 в base64url: `{"key":"…"}`; `404 push_disabled`, если push выключен |
| `POST /api/push/subscribe` | JSON подписки браузера `{"endpoint":"https://…","keys":{"p256dh":"…","auth":"…"}}`; `200 {"ok":true}` |
| `POST /api/push/unsubscribe` | `{"endpoint":"https://…"}`, идемпотентно |

Все три требуют валидную cookie-сессию, если аутентификация PWA включена.
Endpoint подписки обязан быть `https://` DNS-именем на 443: IP-литералы и
нестандартные порты отклоняются, чтобы подписка не превратила сервер в
SSRF-прокси. Подписки живут в RAM (до 64) и переподписываются клиентом после
рестарта.

Отправка: `POST` на endpoint с `Authorization: vapid t=<ES256 JWT>, k=<pubkey>`,
`Content-Encoding: aes128gcm`, `TTL: 600`, `Urgency: normal`. Тело — RFC 8188:
`salt(16) || rs(4) || idlen(1)=65 || as_pub(65) || AES-128-GCM(payload || 0x02)`.
Ключи выводятся по RFC 8291 из ECDH и `auth_secret`. Push ставится в очередь
только для входящих `messageText`, когда нет активных WS-соединений.

### `GET /api/billing/history`

Прокси истории платежей с сервера лицензий (mTLS-запрос выполняется
C-сервером). Ответ — сырой payload `{"payments":[...]}`; при ненастроенном
лицензионном канале — `501 billing_not_configured`, при отказе сервера
лицензий — `403 license_unavailable` или `503 license_busy`.

## 4. Статика из in-memory VFS

- `GET /` → `index.html` из VFS, `Cache-Control: no-cache` + `ETag`.
- `GET /assets/app.js`, `GET /assets/app.css` и другие нехэшированные ассеты →
  `Cache-Control: no-cache` + `ETag`: браузер перепроверяет файл при каждом
  запуске и получает `304`, только если он не изменился.
- `Cache-Control: public, max-age=31536000, immutable` выдаётся только для
  версионированных имён вида `name.<8+ hex>.js|css`; сейчас фронтенд работает
  без сборки, поэтому таких файлов нет.
- `ETag` = `sha256` файла; поддержка `If-None-Match` → `304`.
- Сжатие: `Accept-Encoding: gzip` → отдаётся gzip-вариант из VFS (если есть), `Content-Encoding: gzip`, `Vary: Accept-Encoding`.
- Отсутствующий файл → `404` (не `index.html`, чтобы не маскировать ошибки).

## 5. Медиа и файлы

| Эндпоинт | Заголовки | Условие |
|---|---|---|
| `GET /media/<file_id>` | `Content-Type: <whitelist>`, `Content-Disposition: inline`, `nosniff`, `Accept-Ranges: bytes` | только MIME из whitelist |
| `GET /download/<file_id>` | `Content-Type: application/octet-stream`, `Content-Disposition: attachment; filename="..."`, `nosniff` | любые остальные файлы |

Whitelist MIME для `/media`: `video/mp4`, `video/webm`, `audio/ogg`, `audio/mpeg`, `audio/mp4`,
`audio/flac`, `image/jpeg`, `image/png`, `image/webp`, `image/gif`. Всё остальное, включая `text/html`,
`image/svg+xml`, `application/pdf`, архивы и APK, — только через `/download`.

`Range: bytes=start-end`:

- валидный диапазон → `206 Partial Content`, `Content-Range: bytes start-end/total`, `Content-Length: end-start+1`;
- несколько диапазонов → `416 Range Not Satisfiable` (не поддерживаем multipart/byteranges);
- `end` за пределами файла обрезается до `total-1`;
- отсутствующий файл в кэше TDLib → `404` с `{"error":"file_not_ready"}` и подсказкой повторить после `updateFile`.

Файлы TDLib на диске отдаются `sendfile()`; ассеты из RAM — `writev()`.

## 6. WebSocket

### 6.1 Рукопожатие

Проверки по порядку:

1. `Upgrade: websocket` и `Connection: Upgrade` (без учёта регистра).
2. `Sec-WebSocket-Version: 13`.
3. `Sec-WebSocket-Key` — валидный base64, 16 байт после декодирования.
4. Cookie `sid` — валидная, не истёкшая сессия.
5. `Origin` — **точное** совпадение с `https://<домен>` из конфига.

Любая ошибка → `403` и закрытие без `101`. Успех: `101 Switching Protocols` + `Sec-WebSocket-Accept`.

### 6.2 Фреймы

- Текстовые фреймы только UTF-8 JSON; бинарные фреймы от клиента запрещены (`1003`).
- Максимум входящего сообщения — **64 КБ**; больше → `1009 Message Too Big` и закрытие.
- Фрагментация поддерживается, суммарный размер собранного сообщения ≤ 64 КБ.
- Маскирование обязательно (`1002` при отсутствии маски).
- `ping` → `pong`; сервер шлёт свой `ping` каждые 30 с, отсутствие `pong` 2 цикла → закрытие.
- RSV-биты должны быть нулевыми (расширения не согласуются).

### 6.3 Сообщения

Запрос клиента:

```json
{ "id": 42, "method": "sendMessage", "params": { "chat_id": 123, "input_message_content": { } } }
```

Сервер преобразует его в запрос TDLib: `@type` = `method`, поля `params`
разворачиваются на верхний уровень, а `id` переносится в строковый `@extra`
(`{"@type":"sendMessage","@extra":"42","chat_id":123,...}`). Поле `@extra` —
служебное: клиенту запрещено задавать его как на верхнем уровне, так и внутри
`params`, иначе запрос отклоняется с `400 bad_request`.

Ответ:

```json
{ "id": 42, "ok": true, "result": { "@type": "message", "id": 999 } }
{ "id": 42, "ok": false, "error": { "code": 429, "message": "rate_limited", "retry_after_ms": 12000 } }
{ "id": 42, "ok": false, "error": { "code": 403, "message": "method_not_allowed", "method": "getSupergroupMembers" } }
```

Сервер регистрирует `id` запроса до отправки в TDLib (таблица `id → соединение`,
TTL 60 с): ответ с этим `id` уходит только инициатору, даже если открыто
несколько вкладок. События без `id` рассылаются всем активным WS-соединениям;
при закрытии соединения его ожидания снимаются.

События сервера (без `id`):

```json
{ "event": "updateNewMessage", "data": { "@type": "updateNewMessage", "message": { } } }
{ "event": "authState", "data": { "@type": "authorizationStateWaitCode",
                                  "code_info": { "phone_number": "+7***", "type": { "@type": "authenticationCodeTypeTelegramMessage" } } } }
{ "event": "licenseState", "data": { "status": "grace", "grace_until": "2026-12-14T00:00:00Z" } }
{ "event": "bundleUpdated", "data": { "version": "1.4.2", "requires_reload": false } }
{ "event": "ready", "data": { "protocol_version": 1 } }
```

Коды ошибок приложения: `400 bad_request`, `401 unauthorized`, `403 method_not_allowed`,
`404 not_found`, `409 invalid_state`, `413 too_large`, `429 rate_limited`, `500 internal`,
`503 tdlib_not_ready`.

### 6.4 Разрешённые методы (allowlist)

`sendMessage`, `editMessageText`, `deleteMessages`, `getChats`, `getChat`, `getChatHistory`,
`getMessage`, `getMessageLink`, `downloadFile`, `cancelDownloadFile`, `getFile`, `viewMessages`,
`openChat`, `closeChat`, `getMe`, `getUser`, `setAuthenticationPhoneNumber`, `checkAuthenticationCode`,
`checkAuthenticationPassword`, `resendAuthenticationCode`, `getAuthorizationState`, `setTdlibParameters`,
`getChatFolders`, `getChatFolder`, `getUserFullInfo`, `sendChatAction`, `getRemoteFile`, `searchChatMessages`,
`getChatNotificationSettings`, `setChatNotificationSettings`, `getWebPushSubscriptions`-подобные служебные.

Всё, чего нет в списке, отклоняется с `403 method_not_allowed` **до** вызова TDLib.

### 6.5 Лимиты (режим дефолтного api_id)

| Класс | Методы | Лимит |
|---|---|---|
| login | `setAuthenticationPhoneNumber`, `resendAuthenticationCode` | 2 / 5 мин, 5 / сутки |
| send | `sendMessage`, `editMessageText` | 30 / мин |
| join | вход в чаты/каналы | 10 / час |
| search | `searchChatMessages`, `getChatHistory` | 1 / 5 с |

В режиме собственного `api_id`/`api_hash` остаются только технические лимиты (64 КБ на фрейм, allowlist).

## 7. Формат бандла PWA (VFS)

`tar.gz`, внутри `manifest.json`:

```json
{ "version": "1.4.2", "min_server_version": "0.1.0", "channel": "stable", "build_id": "20261130T0700Z",
  "files": [ { "path": "/index.html", "sha256": "hex", "size": 1234, "mime": "text/html",
               "immutable": false },
             { "path": "/assets/app.9f2c1a.js", "sha256": "hex", "size": 88123,
               "mime": "text/javascript", "immutable": true } ] }
```

Правила:
- Пути в манифесте обязаны проходить `tg_path_is_safe()`; иначе бандл отвергается целиком.
- `sha256` каждого файла проверяется при распаковке; несовпадение → отказ от бандла.
- Подпись манифеста — bundle-signing ключ, делегированный root (`scope=bundle`).
- Бандл не содержит `api_id`/`api_hash` и не содержит секретов.
- `version` монотонна; сервер не принимает бандл с версией ниже текущей (anti-rollback).

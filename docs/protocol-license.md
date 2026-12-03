# Протокол: C-сервер инстанса ↔ сервер лицензий

Версия протокола: **1** (файл `protocol_version` в обоих репозиториях).

## 1. Транспорт и аутентификация

- HTTPS/1.1, TLS 1.3, **mTLS**: клиентский сертификат инстанса выпускается при установке,
  сервер лицензий проверяет его и сопоставляет `sha256` отпечаток с `instances.cert_sha256`.
- TLS терминируется на Caddy. Клиентский сертификат передаётся приложению заголовком
  `X-Client-Cert` (base64 от DER). Caddy **перезаписывает** этот заголовок значением из
  TLS-сессии (`{http.request.tls.client.certificate_der_base64}`), поэтому прислать свой
  заголовок снаружи нельзя. Приложение слушает только `127.0.0.1` и трактует заголовок
  как доверенный исключительно в этой конфигурации.
- Пиннинг: клиент фиксирует `SPKI` сервера лицензий после первого успешного `ping`.
  Смена ключа допускается только через делегацию, подписанную root-ключом.
- `Content-Type: application/json; charset=utf-8`, тело ≤ 64 КБ для всех запросов,
  кроме `/v1/bundle/download` и `/v1/admin/export`.
- Каждый подписанный ответ содержит заголовки:
  - `X-Tgpwa-Server-Id` — идентификатор сервера;
  - `X-Tgpwa-Seq` — монотонный счётчик ответов сервера;
  - `X-Tgpwa-Sig` — Ed25519-подпись (base64) от строки
    `server_id + "\n" + seq + "\n" + sha256_hex(body)`, где `seq` — десятичное
    число из `X-Tgpwa-Seq`, а `sha256_hex` — 64 строчных hex-символа.
  Подпись проверяется открытым ключом из текущей делегации сервера.

## 2. Конверт запроса

```json
{
  "protocol_version": 1,
  "request_id": "b0f1c2d3-...",
  "instance_id": "5f0c...uuid",
  "client_time": "2026-11-30T07:00:00Z",
  "payload": { }
}
```

- `request_id` — UUID v4, уникален в пределах инстанса; сервер хранит его 24 часа для идемпотентности
  небезопасных повторов (например, `instance/import`).
- `client_time` — для диагностики расхождения часов; при расхождении > 10 минут сервер возвращает
  `409 clock_skew`, клиент повторяет запрос после синхронизации.

## 3. Конверт ответа

```json
{
  "protocol_version": 1,
  "request_id": "b0f1c2d3-...",
  "ok": true,
  "server_id": "lic-eu-1",
  "seq": 1043,
  "server_time": "2026-11-30T07:00:01Z",
  "payload": { }
}
```

Ошибка:

```json
{
  "protocol_version": 1,
  "request_id": "b0f1c2d3-...",
  "ok": false,
  "error": { "code": "license_expired", "message": "paid_until in the past", "retry_after": 0 }
}
```

Коды ошибок: `bad_request`, `unauthorized`, `cert_mismatch`, `instance_banned`, `instance_not_found`,
`stale_receipt`, `license_expired`, `trial_expired`, `bundle_not_found`, `bundle_revoked`,
`version_too_old`, `clock_skew`, `rate_limited`, `internal`, `db_unavailable`.

## 4. Endpoints

### 4.1 `GET /v1/ping`

Ответ `payload`:

```json
{
  "server_id": "lic-eu-1",
  "protocol_version": 1,
  "min_client_version": "0.1.0",
  "delegation": { "server_id": "lic-eu-1", "signing_pubkey": "base64", "endpoints": ["https://..."],
                  "valid_from": "...", "valid_until": "...", "scope": "license",
                  "sig": "base64(root)" },
  "db": "ok",
  "emergency_list_version": 17
}
```

- `db`: `ok` или `degraded` (сервер жив, но PostgreSQL недоступен; lease и
  запись в БД в этом режиме не выдаются).
- `delegation` может быть `null`, пока сервер не получил делегацию, подписанную
  root-ключом. Такой ответ пригоден только для discovery: клиент не должен
  пиннить ключ сервера до появления делегации.

### 4.2 `POST /v1/instance/register`

Запрос:

```json
{ "telegram_id": 123456789, "phone_hash": "sha256(phone+e164)", "device": { "model": "iPhone 15 Pro",
  "system": "iOS 18.1", "app_version": "0.1.0" } }
```

Поведение:
- если `cert_sha256` уже известен — возвращается существующий инстанс (идемпотентно);
- иначе создаётся инстанс, `trial_ends_at = now() + interval '30 days'`, `status = 'trial'`;
- `telegram_id` уникален: повторная регистрация с другим сертификатом возвращает `409 unauthorized`
  и требует ручного разбора через админку.

Ответ: `{ "instance_id": "...", "trial_ends_at": "...", "status": "trial" }`.

### 4.3 `POST /v1/license/lease`

Запрос: `{ "bundle_channel": "stable", "pinned_version": null }`

Ответ:

```json
{
  "instance_id": "…",
  "status": "active",
  "trial_ends_at": "2026-01-15T00:00:00Z",
  "paid_until": "2027-03-01T00:00:00Z",
  "grace_until": "2026-12-14T00:00:00Z",
  "entitlements": { "default_api_key": true, "custom_api_key": false, "max_frames_per_min": 600 },
  "api": { "api_id": 1234567, "api_hash": "32 строчных hex-символа", "source": "system" },
  "bundle": { "version": "1.4.2", "sha256": "hex", "size": 182344, "channel": "stable",
              "min_server_version": "0.1.0", "etag": "\"1.4.2\"" },
  "emergency_list": { "version": 17, "issued_at": "...", "expires_at": "...",
                      "servers": [ { "server_id": "lic-failover-1", "priority": 10,
                                     "endpoints": ["https://..."], "delegation": { }, "region": "eu" } ],
                      "sig": "base64(root)" },
  "receipt": { "seq": 1043, "instance_id": "…", "telegram_id": 123456789,
               "paid_until": "...", "trial_ends_at": "...", "issued_at": "...", "server_id": "lic-eu-1" },
  "receipt_sig": "base64(server ed25519)"
}
```

`api_hash` передаётся только по mTLS, никогда не логируется и не хранится на диске открытым
текстом: только в RAM (`mlock`) и внутри зашифрованного `license_state.bin` (AES-256-GCM).
В PostgreSQL он хранится зашифрованным AES-256-GCM (`api_credentials.api_hash_enc`,
формат `nonce(12) || ciphertext || tag(16)`, AAD — десятичный `api_id`); ключ задаётся
через `--aead-key` (32 сырых байта) или `TGPWA_AEAD_KEY` (64 hex-символа). Без ключа
`lease` отвечает `503 internal`.

`status` в ответе: `active` (есть оплаченный срок), `trial` (действует пробный период),
`expired` (срок вышел, но `grace_until` ещё не наступил — клиент работает в read-only),
`banned` (ответ `403 instance_banned`). `grace_until = max(paid_until, trial_ends_at) +
grace_days` (по умолчанию 14 дней).

### 4.4 `POST /v1/license/heartbeat`

Запрос: `{ "bundle_channel": "stable", "current_bundle_version": "1.4.2", "status": "running" }`

Ответ — сокращённый lease: `status`, `paid_until`, `grace_until`, `bundle` (только если версия изменилась),
`emergency_list` (только если `version` вырос), новая `receipt`.

Частота: 5–15 минут с jitter. Сервер может вернуть `retry_after` при перегрузке.
Heartbeat не содержит `api_id`/`api_hash` и `entitlements` — только состояние лицензии.

### 4.5 `POST /v1/instance/import`

Запрос:

```json
{ "cert_sha256": "hex", "receipt": { "seq": 1043, "instance_id": "…", "telegram_id": 123456789,
  "paid_until": "...", "trial_ends_at": "...", "issued_at": "...", "server_id": "lic-eu-1" },
  "receipt_sig": "base64" }
```

Проверки (в этом порядке):
1. `cert_sha256` из payload обязан совпасть с отпечатком mTLS-сертификата, иначе
   `409 cert_mismatch` — перенос невозможен без закрытого ключа сертификата;
2. `instance_id` не в `revocations` (`kind='instance'`), иначе `403 instance_banned`;
3. подпись квитанции проверяется ключом из действующей делегации `receipt.server_id`
   (`server_delegations`: `scope IN ('license','bundle')`, `revoked = false`, попадание в
   `valid_from..valid_until`); нет делегации или подпись неверна — `401 unauthorized`;
4. инстанс ищется по `instance_id`; если отсутствует (failover на чистый сервер без
   реплики БД), строка `instances` создаётся из подписанной квитанции: `id`,
   `cert_sha256`, `telegram_id`, `trial_ends_at`, `paid_until`, `last_seq`;
5. `receipt.seq > instances.last_seq`, иначе `409 stale_receipt` (защита от откатов);
6. `cert_sha256` уникален: если сертификат уже привязан к другому инстансу — `409 cert_mismatch`;
   `telegram_id` уникален: занят другим инстансом — `409 telegram_id_conflict`;
   конкурентное создание той же строки — `409 import_conflict` (повторить запрос).

Перенос выполняется в транзакции: `cert_sha256` перепривязывается,
`paid_until` и `trial_ends_at` берутся как `GREATEST(старое, из квитанции)`, обновляются
`last_seq` и `last_seen_at`.

Ответ: полный lease (как в 4.3), включая `api_id`/`api_hash` и новую квитанцию этого сервера.
Это единственный способ восстановить оплаченный срок, если старый сервер недоступен.

#### Формат квитанции и каноническая строка подписи

Квитанция — это объект `receipt` в ответах `lease`, `heartbeat` и `import`. Поля:

| Поле | Тип | Смысл |
|------|-----|-------|
| `seq` | integer | глобально монотонный номер (`receipts.seq`, `BIGSERIAL`); растёт при каждой выдаче |
| `instance_id` | UUID | инстанс, к которому относится квитанция |
| `telegram_id` | integer | Telegram-аккаунт инстанса |
| `paid_until` | ISO-8601 UTC | оплаченный срок на момент выдачи |
| `trial_ends_at` | ISO-8601 UTC | конец пробного периода |
| `issued_at` | ISO-8601 UTC | время выдачи (UTC, `YYYY-MM-DDTHH:MM:SSZ`) |
| `server_id` | string | сервер лицензий, выдавший квитанцию |

Подпись — Ed25519 (`receipt_sig`, base64, 64 байта) ключом `server_id`, делегированным root.
Подписывается ровно эта строка (UTF-8, без завершающего `\n`, поля через `\n`):

```
server_id \n seq \n instance_id \n telegram_id \n paid_until \n trial_ends_at \n issued_at
```

`seq` — десятичное число без ведущих нулей и знака. Строки времени — в формате
`YYYY-MM-DDTHH:MM:SSZ`. Любое изменение поля ломает подпись; клиент обязан проверять её
ключом из делегации `server_id`, полученной из `emergency_list` или discovery.

### 4.6 `GET /v1/bundle/current`

Требует mTLS. Канал и `pinned_version` берутся из записи инстанса
(`instances.bundle_channel`, `instances.pinned_version`). Если `pinned_version` задан и версия
ещё не отозвана — возвращается именно она; если отозвана или отсутствует — текущая версия
канала. Query: `if_none_match=<etag>` (значение может быть percent-encoded).

Ответ: `200` с манифестом в `payload` и заголовком `ETag: "<version>"`, либо
`304 Not Modified` при совпадении `If-None-Match`. Если в канале нет ни одной живой версии —
`404 bundle_not_found`. Манифест:

```json
{ "version": "1.4.2", "sha256": "hex", "size": 182344, "channel": "stable",
  "min_server_version": "0.1.0", "signed_by": "bundle-2026-a", "created_at": "..." }
```

### 4.7 `GET /v1/bundle/download`

Требует mTLS. Query: `version=<версия>`; если параметр отсутствует — отдаётся текущая
версия канала инстанса (с учётом `pinned_version`).

Отдаёт `application/gzip` тело бандла (tar.gz) с заголовками `ETag`,
`X-Tgpwa-Bundle-Version`, `X-Tgpwa-Bundle-Sha256`, `X-Tgpwa-Bundle-Sig`.
Клиент обязан проверить подпись манифеста bundle-signing ключом из действующей делегации
`scope=bundle` и `sha256` каждого файла. Отозванная версия недоступна (`404 bundle_not_found`).

#### Манифест бандла и каноническая строка подписи

Подпись — Ed25519 (`X-Tgpwa-Bundle-Sig`, base64, 64 байта) ключом `signed_by` из
`bundle_signing_keys` (не `revoked`, в пределах `valid_from..valid_until`). Подписывается
ровно эта строка (UTF-8, без завершающего `\n`, поля через `\n`):

```
version \n sha256 \n size \n channel \n min_server_version \n signed_by \n created_at
```

`size` — десятичное число без знака. `created_at` — `YYYY-MM-DDTHH:MM:SSZ`.
При публикации сервер проверяет `sha256(blob) == manifest.sha256` и anti-rollback:
версия должна быть строго выше максимальной в канале (сравнение по `major.minor.patch`).
Отзыв версии (`revocations.kind='bundle'`) переключает канал на старшую неотозванную версию.

### 4.8 `POST /v1/pay/webhook`

Вебхук платёжного провайдера. mTLS не требуется (внешний вызов), защита — IP-allowlist
и HMAC-подпись тела.

Заголовки:

- `X-Tgpwa-Pay-Signature` — `hex(HMAC-SHA256(secret, raw_body))`, 64 символа;
- `X-Forwarded-For` / `X-Real-IP` — первый адрес сверяется с allowlist провайдера
  (`--pay-ips` / `TGPWA_PAY_IPS`); пустой allowlist отключает проверку.

Тело — плоский JSON (не конверт):

```json
{ "payment_id": "prov-123", "instance_id": "uuid", "amount": 1500,
  "currency": "EUR", "months": 3, "status": "paid" }
```

- `payment_id` — 1..128 символов `[A-Za-z0-9._:@-]`, ключ идемпотентности;
- `instance_id` — UUID существующего инстанса;
- `amount` — целое > 0; `currency` — 3..8 заглавных букв; `months` — 1..120;
- `status` — `paid` | `refunded` | `failed`.

Обработка (одна транзакция):

```sql
SELECT id, status FROM instances WHERE id = $1 FOR UPDATE;
INSERT INTO payments (...) VALUES (...) ON CONFLICT (payment_id) DO NOTHING RETURNING payment_id;
-- при status='paid':
UPDATE instances
   SET paid_until = GREATEST(now(), paid_until, trial_ends_at) + make_interval(months => $2),
       status = 'active'
 WHERE id = $1;
```

Если `INSERT` не создал строку — вебхук уже обработан: ответ `200` с `duplicate: true`
и текущим `paid_until` без повторного продления. `refunded`/`failed` только фиксируют
платёж, сроки не меняются. Забаненный инстанс — `403 instance_banned`.

Ответы (plain JSON, без подписи сервера):

| Код | Тело |
|---|---|
| 200 | `{"ok":true,"duplicate":false,"status":"active","paid_until":"..."}` |
| 400 | `{"ok":false,"error":"invalid_months"}` и т.п. |
| 401 | `{"ok":false,"error":"invalid_signature"}` |
| 403 | `{"ok":false,"error":"forbidden"}` / `instance_banned` |
| 404 | `{"ok":false,"error":"instance_not_found"}` |
| 503 | `{"ok":false,"error":"db_unavailable"}` / `payment_provider_not_configured` |

### 4.9 `POST /v1/payments/history`

Требует mTLS. Запрос — обычный конверт с пустым `payload: {}`. Сервер находит
инстанс по отпечатку сертификата и возвращает последние 20 платежей:

```json
{ "payments": [
  { "payment_id": "prov-123", "amount": 1500, "currency": "EUR", "months": 3,
    "status": "paid", "created_at": "2026-11-30T07:00:00Z",
    "paid_at": "2026-11-30T07:00:01Z" }
] }
```

Неизвестный или забаненный сертификат — `403 instance_not_found`, недоступная
БД — `503 db_unavailable`/`db_busy`.

### 4.10 `GET /v1/admin/export`

Требует заголовок `X-Tgpwa-Root-Token` — JWT, подписанный root-ключом, `aud=export`, TTL ≤ 10 минут.
Возвращает снимок: инстансы, квитанции, платежи, делегации, версии бандлов.

### 4.11 `GET /.well-known/tgpwa-license.json`

Публичный discovery-документ (без mTLS). Отдаётся последний опубликованный
root-подписанный документ из `discovery_documents`; тело совпадает с подписанным
текстом байт-в-байт.

Формат документа:

```json
{ "protocol_version": 1,
  "updated_at": "2026-11-30T11:04:54Z",
  "endpoints": ["https://lic.example.com:8443"],
  "delegations": [ { "server_id": "lic-eu-1",
                     "signing_pubkey": "base64(raw ed25519)",
                     "valid_until": "2027-01-01T00:00:00Z",
                     "scope": "license" } ],
  "emergency_list": { "version": 17, "issued_at": "...", "servers": [ ] },
  "revocations": { "seq": 42,
                   "items": [ { "kind": "server", "target": "lic-old" } ] } }
```

- `emergency_list` — `null`, если список ещё не опубликован.
- `revocations.items` — последние 100 отзывов в порядке возрастания `seq`.
- Подпись (Ed25519, root-ключ) хранится отдельно от тела: документ формируется
  черновиком (`--print-discovery` / `--write-discovery`) и подписывается offline
  инструментом `rootsign`, затем принимается сервером (`tg_discovery_import`).

Заголовки ответа:

- `ETag: "<updated_at>"`; при совпадении `If-None-Match` — `304 Not Modified`;
- `Access-Control-Allow-Origin: *` (документ публичный и подписан).

Anti-rollback: документ с `updated_at` не новее последнего сохранённого
отклоняется (`TG_ERR_STATE`), даже если подпись верна.

DNS TXT-запись для домена (`--print-discovery-txt`) указывает на документ и его хеш:

```
_tgpwa-license.example.com. 300 IN TXT
  "v=tgpwa1; url=https://lic.example.com/.well-known/tgpwa-license.json; sha256=<hex>"
```

`sha256` — от текста последнего документа; клиент сверяет его с телом ответа.
Статическое зеркало (CDN / GitHub raw) публикует тот же подписанный текст,
полученный через `--write-discovery`; доверие обеспечивается только подписью.

## 5. Идемпотентность и повторы

- Повтор с тем же `request_id` возвращает закэшированный ответ (24 часа).
- Повторы только для `lease`, `heartbeat`, `import`, `register`; для `pay/webhook` — по `payment_id`.
- Backoff клиента: 1 с → 2 → 4 → 8 → … → 5 мин, с jitter ±20 %.

## 6. Лимиты

| Endpoint | Лимит |
|---|---|
| `/v1/ping` | 60/мин на IP |
| `/v1/license/lease` | 10/мин на инстанс |
| `/v1/license/heartbeat` | 6/мин на инстанс |
| `/v1/instance/import` | 5/час на инстанс |
| `/v1/bundle/download` | 5/час на инстанс |
| `/v1/pay/webhook` | 120/мин на IP (провайдер) |

## 7. Совместимость версий

- Несовпадение `protocol_version` → `426 version_too_old` с полем `min_client_version`.
- Сервер лицензий обязан поддерживать текущую и предыдущую мажорную версию протокола.

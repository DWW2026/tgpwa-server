# Админка сервера лицензий: доступ и безопасность

Админка — второй HTTP-сервер того же процесса `tgpwa-license`, слушающий
`127.0.0.1:8090` (за Caddy на отдельном домене). Наружу порт не публикуется.

## Модель доступа

| Слой | Механизм |
|---|---|
| Транспорт | HTTPS на Caddy, `client_auth { mode require_and_verify }` с **отдельным** админ-CA |
| Сертификат | Caddy передаёт `X-Client-Cert` (base64 DER); сервер считает `sha256` и при необходимости сверяет с `admins.cert_sha256` |
| Пароль | argon2id (`t=3, m=64 MiB, p=1`, соль 16 байт, хеш 32 байта), хранение в `admins.pass_hash` |
| Второй фактор | TOTP (RFC 6238, SHA-1, 6 цифр, шаг 30 с, окно ±1 шаг) |
| Сессия | случайный 32-байтный `sid` в cookie `tgpwa_admin_sid`; `HttpOnly; Secure; SameSite=Strict; Path=/admin` |
| Таймауты | простой 15 минут (`last_seen`), абсолютный срок 8 часов (`expires_at`) |
| CSRF | случайный 32-байтный токен в `admin_sessions.csrf_token`; поле `csrf_token` в формах или заголовок `X-CSRF-Token` |
| Rate limit | 5 попыток за 5 минут по логину и по IP (в памяти процесса) |
| Аудит | `admin_audit` (append-only): `admin.login`, `admin.login_failed`, `admin.login_rate_limited`, `admin.logout`, `admin.sessions_revoked` |

Ответы админки содержат `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
`Referrer-Policy: no-referrer`, строгий `Content-Security-Policy` (без inline-скриптов)
и `Strict-Transport-Security`.

## RBAC

| Роль | Права |
|---|---|
| `viewer` | чтение |
| `operator` | продления, баны |
| `admin` | бандлы, аварийные серверы, ключи, отзыв всех своих сессий |
| `owner` | администраторы и публикация root-операций |

Проверка — `tg_admin_role_at_least()`. Каждое действие экрана валидирует сессию,
CSRF-токен и минимальную роль (`action_allowed()`); необратимые операции
пишутся в `admin_audit`.

## Создание администратора

```sh
export TGPWA_ADMIN_PASSWORD='...'          # обязательно
export TGPWA_ADMIN_TOTP='GEZDGNBV...'      # base32, обязательно
export TGPWA_ADMIN_ROLE='owner'            # по умолчанию owner
export TGPWA_ADMIN_CERT='<sha256 hex>'     # опционально: привязка к сертификату
tgpwa-license --admin-add alice
```

Команда идемпотентна: повторный вызов обновляет пароль, TOTP, роль и привязку
сертификата. Секреты не печатаются.

## HTTP-маршруты

| Метод | Путь | Роль | Назначение |
|---|---|---|---|
| `GET` | `/admin/login` | — | форма входа |
| `POST` | `/admin/login` | — | проверка mTLS + пароля + TOTP, выдача cookie |
| `GET` | `/admin` | viewer | сводка (dashboard) |
| `POST` | `/admin/logout` | viewer | выход (требует CSRF) |
| `POST` | `/admin/sessions/revoke-all` | admin | отзыв всех сессий админа |
| `GET` | `/admin/healthz` | — | healthcheck для Caddy |
| `GET` | `/admin/instances` | viewer | список инстансов с поиском `q` |
| `GET` | `/admin/instances/view` | viewer | карточка инстанса (`?id=`): продление, статус, заметка, квитанции, платежи |
| `POST` | `/admin/instances/extend` | operator | продление `paid_until` на N месяцев |
| `POST` | `/admin/instances/status` | operator | `ban`/`unban` |
| `POST` | `/admin/instances/note` | operator | заметка по инстансу |
| `GET` | `/admin/payments` | viewer | список платежей |
| `POST` | `/admin/payments/manual` | operator | ручное начисление (идемпотентно по `payment_id`) |
| `GET` | `/admin/bundles` | viewer | список бандлов и их версий |
| `POST` | `/admin/bundles/revoke` | admin | отзыв версии бандла |
| `GET` | `/admin/emergency` | viewer | аварийные серверы и версии списков |
| `POST` | `/admin/emergency/upsert` | admin | добавление/обновление аварийного сервера |
| `POST` | `/admin/emergency/probe` | admin | внеплановый probe сервера |
| `GET` | `/admin/delegations` | viewer | делегации bundle-signing ключа |
| `POST` | `/admin/delegations/revoke` | admin | отзыв делегации |
| `GET` | `/admin/keys` | viewer | ключи (signing/root) |
| `POST` | `/admin/keys/add` | admin | добавление публичного ключа |
| `POST` | `/admin/keys/disable` | admin | отключение ключа |
| `GET` | `/admin/audit` | viewer | журнал аудита (фильтры, последние 200) |
| `GET` | `/admin/system` | viewer | версия, размер БД, счётчики, текущие бандлы, настройки |
| `GET` | `/admin/root-ops` | viewer | очередь offline-подписи + формы черновиков |
| `GET` | `/admin/root-ops/view` | viewer | карточка операции (`?id=`): текст для подписи, применение |
| `POST` | `/admin/root-ops/create-emergency` | owner | черновик emergency-списка |
| `POST` | `/admin/root-ops/create-discovery` | owner | черновик discovery-документа |
| `POST` | `/admin/root-ops/apply` | owner | приложить подпись и применить |
| `POST` | `/admin/root-ops/cancel` | owner | отклонить операцию |

`GET /admin*` без валидной cookie отвечает `303 Location: /admin/login`.
`POST` без CSRF — `403`. Просроченная или простаивающая сессия удаляется и
трактуется как неаутентифицированная. Все страницы SSR: HTML собирается на C
через builder (`hb_add`) с обязательным экранированием (`tg_html_escape`,
`hb_esc`), без inline-скриптов.

## Root-операции (offline-подпись)

Форматы канонических текстов и проверка подписи описаны в
[`root-ops.md`](root-ops.md).

Сервер лицензий **не хранит root-ключ**. Операции, требующие root-подписи,
проходят через очередь `pending_root_ops`:

1. На экране `/admin/root-ops` владелец создаёт черновик:
   - emergency-список: `version`, `issued_at`, `expires_at`, JSON-массив серверов;
   - discovery-документ: собирается из текущих делегаций, emergency-списка
     и отзывов (`tg_discovery_build`).
   Сервер формирует канонический текст и сохраняет его в `unsigned_text`.
2. В карточке операции `/admin/root-ops/view?id=N` текст копируется в файл
   `payload.txt`.
3. Оператор на изолированной машине подписывает его:

   ```sh
   rootsign keygen --out root.key           # один раз, файл 0600
   rootsign sign --key root.key --in payload.txt
   # → {"signed_text":"...","sig":"base64"}
   ```

4. В карточке операции вставляются `signed_text` и `sig`, нажимается
   «Приложить и применить». Сервер:
   - требует побайтового совпадения `signed_text` с сохранённым `unsigned_text`
     (защита от подмены);
   - проверяет Ed25519-подпись публичным root-ключом (`--root-pubkey`);
   - применяет операцию через `tg_emergency_import` / `tg_discovery_import`
     (anti-rollback по `version` и `updated_at`);
   - фиксирует статус `applied` или текст ошибки (`bad_signature`, `bad_state`,
     `expired`, `bad_format`) и пишет `admin_audit`.

Статусы операции: `pending` → `signed` → `applied` | `rejected`.
При ошибке применения статус остаётся `signed`, ошибка сохраняется в `error`,
операцию можно отменить.

`rootsign verify --pubkey <base64|hex> --in payload.txt --sig <base64>`
проверяет подпись без применения.

## Ограничения текущей реализации

- **Загрузка бандлов** через веб-форму не реализована: бандлы принимаются
  программно (`tg_bundle_store`) и из CI; в админке доступны список и отзыв
  версий. Root-операции `issue_delegation`/`revoke`/`rotate_key` присутствуют
  в схеме, но UI пока поддерживает `publish_emergency` и `publish_discovery`.
- **Экспорт/импорт снимка БД, репликация и бэкапы** — задача 27.
- Экран `system` показывает размер БД через `pg_database_size(current_database())`
  и счётчики по основным таблицам; изменение настроек — только через CLI/конфиг.

## Замечания

- Пароль и TOTP-секрет никогда не логируются; `pass_hash` и `totp_secret` —
  `BYTEA`, TOTP хранится в сыром виде (20 байт после base32-декодирования).
- При отсутствии `libargon2.so.1` сборка завершается ошибкой с подсказкой
  установить `libargon2-1`/`libargon2-dev`.
- Админка не хранит root-ключ: root-операции выполняются offline (задача 26).

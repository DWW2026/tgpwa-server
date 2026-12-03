# Модель безопасности

## 1. Что защищаем

| Актив | Угроза | Мера |
|---|---|---|
| Сессия Telegram пользователя | кража через XSS/CSRF | HttpOnly cookie, CSP без inline, SameSite=Strict, проверка Origin на WS |
| `api_id`/`api_hash` | утечка через диск/дамп | только RAM + `mlock`, `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0` |
| История переписки | утечка в кэш браузера | `sw.js` не кэширует API и медиа; только статика |
| Медиа из TDLib | XSS через HTML/SVG | whitelist MIME для inline, всё остальное — attachment + octet-stream |
| Сервер инстанса | доступ из интернета без сертификата | mTLS на Caddy, `require_and_verify` |
| Сервер лицензий | подмена/подделка ответов | mTLS, SPKI-пиннинг, Ed25519-подписи, anti-rollback по `seq` |

## 2. Слои

### 2.1 Транспорт

- Caddy: TLS 1.3, HSTS `max-age=31536000; includeSubDomains`, `client_auth { mode require_and_verify }`
  с CA инстанса. Без клиентского сертификата соединение рвётся до HTTP.
- C-сервер слушает только `127.0.0.1:8081`; наружу не публикуется.
- Админка сервера лицензий — отдельный домен, отдельный CA, отдельный порт `127.0.0.1:8090`.

### 2.2 Приложение

- Вход по паролю/PIN → `sid` (32 случайных байта), cookie `HttpOnly; Secure; SameSite=Strict`.
- Ротация `sid` при каждом входе; TTL 7 дней; серверный список сессий в памяти (`mlock`).
- Rate limit логина: 5 попыток / 5 минут на IP, затем `429`.
- Lock screen в PWA: PIN или WebAuthn по бездействию 1–5 минут и при сворачивании.

### 2.3 WebSocket

- Точное совпадение `Origin` с конфигом; сравнение побайтовое, без подстановочных знаков.
- Cookie обязательна; без неё `403` до `101`.
- Лимит входящего сообщения 64 КБ, маскирование обязательно, RSV = 0, фрагментация ограничена.
- Idle-таймаут 60 с, серверный ping каждые 30 с.

### 2.4 Разбор ввода

- HTTP: заголовки ≤ 8 КБ, путь проходит `tg_path_is_safe()`, никакого URL-декодирования пути
  (закодированный traversal не может превратиться в реальный).
- JSON: `yyjson` с лимитом глубины 32 и числа узлов; все указатели проверяются на `NULL`.
- Все методы TDLib проходят allowlist; неизвестные отклоняются до вызова TDLib.

### 2.5 Секреты в памяти

```c
prctl(PR_SET_DUMPABLE, 0);
setrlimit(RLIMIT_CORE, {0, 0});
madvise(secret_page, len, MADV_DONTDUMP);
mlock(secret_page, len);   /* ошибка = fail-closed, старт прерывается */
```

- `mlock` применяется к: `api_id`/`api_hash`, cookie-секрету, `license_state`, emergency-списку, VFS бандла.
- В systemd: `LimitMEMLOCK=infinity`, `NoNewPrivileges=yes`, `ProtectSystem=strict`,
  `ProtectHome=yes`, `PrivateTmp=yes`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`.
- При остановке секреты затираются `explicit_bzero` перед `munlock`.

### 2.6 Заголовки ответов

```
Content-Security-Policy: default-src 'self'; img-src 'self' data:; media-src 'self';
  connect-src 'self' wss://<домен>; script-src 'self'; style-src 'self';
  frame-ancestors 'none'; base-uri 'none'; form-action 'self'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Permissions-Policy: geolocation=(), camera=(), microphone=(), payment=()
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
```

### 2.7 Фронтенд

- Текст сообщений выводится только через `textContent`/`createTextNode`; `innerHTML` запрещён линтером.
- Токены и сессии не хранятся в `localStorage`/`sessionStorage`.
- `sw.js` кэширует только статические ассеты; API и медиа — `network only`.
- Сторонние CDN и шрифты запрещены: всё отдаётся с того же origin.

## 3. Модель угроз (кратко)

| Сценарий | Реакция |
|---|---|
| Кража cookie через XSS | CSP без inline + `textContent` + HttpOnly → cookie недоступна JS |
| CSRF на `/api/login` и WS | SameSite=Strict + точный Origin + CSRF-токен для админки |
| Подделка WS-рукопожатия с чужого сайта | Origin не совпал → `403`, соединение не установлено |
| `../` в URL | `400` и закрытие, VFS не участвует в разрешении путей |
| Загрузка HTML/SVG как медиа | `/download` с `attachment` + `octet-stream`, `/media` только по whitelist |
| DoS большими заголовками/фреймами | лимиты 8 КБ / 64 КБ, немедленное закрытие |
| Попытка `getSupergroupMembers` | `403 method_not_allowed`, в TDLib не уходит |
| Подмена сервера лицензий | SPKI-пин + подпись делегации root |
| Откат квитанции | монотонный `seq`, сохранённый максимум |
| Компрометация админки | отдельный CA, TOTP, RBAC, аудит, root-ключ offline |

## 4. Чек-лист перед релизом

- [x] `-Wall -Wextra -Wpedantic -Werror` без предупреждений.
- [x] ASan/UBSan прогон тестов и детерминированный fuzz-smoke HTTP/WS
  (`tests/test_fuzz.c`, тест `fuzz_smoke`).
- [x] `valgrind --leak-check=full` на сценариях login/lease/media в CI
  (job `valgrind`, тесты `auth`, `license_client`, `media`, `httpd`, `fuzz_smoke`).
- [x] Нет `strcpy`, `sprintf`, `gets`, `alloca` в коде (проверка grep в CI).
- [x] Все `malloc`/`calloc`/`realloc`/`strdup` проверены на `NULL` (аудит 55
  вызовов в `common/`, `server/`, `licensesrv/`, `tools/`).
- [x] `mlock` покрывает все секреты, при ошибке — старт прерывается.
- [x] CSP и защитные заголовки присутствуют на всех ответах, включая ошибки.
- [x] Медиа: whitelist MIME, `nosniff`, `attachment` для не-медиа.
- [x] Инсталлятор проверяет minisign-подпись артефактов до запуска
  (`TGPWA_MINISIGN_PUBKEY`), релизный workflow подписывает `sha256sums.txt`.
- [x] В артефактах нет ключей, `.env`, `license_state.bin`, дампов
  (CI-job `secrets` + состав пакета в `release.yml`).

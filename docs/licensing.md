# Лицензирование и распространение бандла PWA

## 1. Лицензия кода

- Публичный репозиторий `tgpwa-server`, включая `web/`, распространяется под **AGPL-3.0-only**.
- SPDX-заголовок `SPDX-License-Identifier: AGPL-3.0-only` обязателен в каждом исходнике.
- Вклад принимается под **DCO** (`git commit -s`), CLA не требуется.
- `NOTICE` содержит перечень зависимостей и их лицензий.
- Обязательства AGPL закрываются публичностью исходников в том же теге, из которого собран релиз.

## 2. Товарные знаки

`TRADEMARK.md` описывает: имя, логотип и домены не лицензируются; форк обязан переименоваться;
неофициальные сборки показывают постоянную плашку «unofficial build» и не используют автообновление
от официального сервера лицензий.

## 3. Что где живёт

| Артефакт | Репозиторий | Сборка | Подпись | Доставка |
|---|---|---|---|---|
| Исходники `common/`, `server/`, `web/` | публичный | — | — | GitHub, тег `vX.Y.Z` |
| Бинарь `tgpwa-server` | публичный | публичный CI | minisign release-ключ | GitHub Releases |
| Официальный бандл PWA | приватный | приватный CI | bundle-signing ключ от root | **только** сервер лицензий |
| Бинарь `tgpwa-license` | приватный | приватный CI | minisign release-ключ | приватный registry |
| `install-server.sh` | публичный | публичный CI | minisign | GitHub Releases + сайт |
| `install-license.sh` | приватный | приватный CI | minisign | приватный репозиторий |

Бандл PWA **никогда** не публикуется в GitHub Releases и не имеет прямых публичных ссылок.

## 4. Каналы бандла

| Канал | Кому | Частота релизов | Риск |
|---|---|---|---|
| `stable` | по умолчанию всем | раз в 1–2 недели | минимальный |
| `beta` | опт-ин, инстансы тестировщиков | по готовности | средний |
| `canary` | CI-инстансы | каждый merge | высокий |

- Канал задаётся в `instances.bundle_channel` и может быть переопределён пользователем в настройках PWA.
- `pinned_version` фиксирует версию и отключает автообновление до снятия пина.
- Откат: `UPDATE bundles SET is_current = false` для плохой версии и `true` для предыдущей;
  инстансы получают прежнюю версию при следующем `bundle/current`, но **не ниже** `min_supported_version`.

## 5. Целостность и anti-rollback

1. Манифест бандла подписан bundle-signing ключом; делегация ключа подписана root (`scope=bundle`).
2. `sha256` каждого файла из манифеста проверяется при распаковке в RAM.
3. `version` монотонна: версия ниже текущей отвергается.
4. `min_server_version` — если C-сервер старее, бандл не применяется, а сервер обязан обновиться.
5. `revocations(kind=bundle)` отзывает конкретную версию: инстанс обязан перейти на разрешённую
   или, если такой нет, переходит в режим «только чтение» и уведомляет пользователя.

## 6. Горячее обновление (atomic swap)

```c
vfs_t *old = atomic_load(&g_current_vfs);
vfs_t *fresh = vfs_unpack_verified(tar_gz, sig, delegations); /* в новую память, mlock */
if (fresh != NULL) {
    atomic_store(&g_current_vfs, fresh);   /* новые запросы видят новый VFS */
    vfs_release(old);                      /* ref_count--, освобождение после последнего ответа */
}
```

- Каждый HTTP-ответ делает `vfs_acquire(vfs)` до отправки и `vfs_release(vfs)` после.
- `vfs_release` при `ref_count == 0` выполняет `munlock` и `free`.
- Обновление не прерывает активные ответы и не требует перезапуска процесса.
- PWA получает событие `bundleUpdated`; перезагрузка страницы — по желанию пользователя
  (кроме случая `min_server_version`, где перезагрузка обязательна).

## 7. Локальная сборка (unofficial)

```sh
./install/install-server.sh --source v0.1.0 --bundle-source=local
```

- Собирает `server/` и `web/` из указанного тега, подписывает бандл локальным ключом.
- В PWA включается плашка «unofficial build», автообновление от официального сервера отключено.
- Дефолтный `api_id` не выдаётся: локальная сборка обязана использовать собственные ключи
  или действующий lease с `custom_api_key = true`.
- Ответственность за соблюдение AGPL при распространении такой сборки лежит на распространителе.

## 8. Обновление ключей

| Ключ | Срок | Ротация |
|---|---|---|
| root | 5 лет | новый ключ подписывается старым, цепочка вшивается в релиз |
| server signing | 1 год | новая делегация от root, старый ключ отзывается через `revocations` |
| bundle-signing | 1 год, `scope=bundle` | новая делегация, старые подписи остаются валидными до истечения |
| release (minisign) | 2 года | публикация нового ключа в репозитории и на сайте, старый отзывается |

При компрометации ключа: `revocations` с монотонным `seq` доставляется всеми каналами,
инстансы обязаны применить отзыв при следующем успешном обмене.

## 9. Клиент лицензий на инстансе

Модуль `server/src/license_client.c` (`tgpwa_license_client`) реализует протокол v1:

- транспорт HTTPS+mTLS передаётся колбэком `tg_license_transport_fn`, поэтому модуль не
  зависит от TLS-библиотеки и тестируется mock-транспортом; штатная реализация —
  `server/src/license_transport.c` (OpenSSL, TLS 1.2+, проверка сертификата по CA,
  mTLS клиентским сертификатом, опциональный пиннинг SPKI сервера);
- запросы `register`, `lease`, `heartbeat`, `instance/import` собирают конверт с
  `request_id` (UUID v4), `instance_id` и `client_time`; коды ошибок сервера
  отображаются в `tg_status_t` (`license_expired` → `TG_ERR_EXPIRED`, `instance_banned` →
  `TG_ERR_AUTH`, `rate_limited` → `TG_ERR_AGAIN`, `clock_skew` → `TG_ERR_AGAIN`);
- `emergency_list` принимается только при `version` больше сохранённой, валидной
  root-подписи (канонический текст `tgpwa-emergency-list-v1`) и `expires_at` в будущем;
- квитанция проверяется делегационным ключом сервера
  (`tg_license_verify_receipt`, строка `server_id\nseq\ninstance_id\ntelegram_id\npaid_until\ntrial_ends_at\nissued_at`);
- состояние (`api_id`, `api_hash`, сроки, квитанция, emergency-список) хранится в
  `tg_license_state_t`; на диск — только `license_state.bin`:
  `"TGLS1" || nonce(12) || AES-256-GCM(plain)`, AAD `tgpwa-license-state-v1`, права `0600`,
  атомарная запись (tmp + `fsync` + `rename`). Ключ — 32 сырых байта из файла инсталлятора;
- бандл PWA кладётся в RAM через `tg_license_bundle_store`: `sha256` сверяется с манифестом,
  копия размещается в `mlock`-памяти и заменяется только при успешной проверке;
- режим работы: `active` (paid/trial), `grace` (до `grace_until`, полный режим),
  `readonly` (grace истёк — отправка блокируется), `unknown` (состояния нет).

Проверка состояния из CLI:

```sh
tgpwa-server --license-state /var/lib/tgpwa/license_state.bin \
  --license-state-key /etc/tgpwa/license-state.key --check-license
```

При старте сервер сам обновляет аренду, если заданы `--license-url`, `--license-cert`,
`--license-cert-key`, `--license-state`, `--license-state-key` (опционально `--license-ca`,
`--license-spki`, `--license-root-pubkey`): выполняется `heartbeat`, состояние переписывается
на диск; при сетевой ошибке сервер продолжает работу по сохранённой копии в grace/readonly.

Первичная регистрация (инсталлятор, до первого запуска сервиса):

```sh
tgpwa-server --license-url https://lic.example.com:8443 --license-ca /etc/tgpwa/license-ca.pem \
  --license-cert /etc/tgpwa/client.crt --license-cert-key /etc/tgpwa/client.key \
  --license-state /var/lib/tgpwa/license_state.bin \
  --license-state-key /etc/tgpwa/license-state.key \
  --license-register '123456789:sha256(phone+e164)'
```

Команда выполняет `register` и первый `lease`, сохраняет состояние и печатает `instance_id`,
режим и `paid_until`. `api_hash` хранится только внутри зашифрованного `license_state.bin`
(и в RAM), открытым текстом на диск не попадает.

Команда печатает `mode`, `status`, `paid_until`, `grace_until`, версию emergency-списка и
`api_id`, не раскрывая `api_hash`; код возврата `2` — режим `readonly`.

# Root-операции и offline-подпись

Root-ключ Ed25519 — корень доверия всей схемы лицензирования. Он **никогда не
хранится на сервере лицензий**. Артефакты, которые должны быть подписаны root,
формируются сервером как канонический текст, подписываются на изолированной
машине оператора и возвращаются на сервер уже в виде `signed_text + signature`.

## Очередь операций

Сервер ведёт таблицу `pending_root_ops`:

| Поле | Назначение |
|---|---|
| `id` | идентификатор операции |
| `kind` | `publish_emergency`, `publish_discovery` (также зарезервированы `issue_delegation`, `revoke`, `rotate_key`) |
| `payload` | структурированные параметры (JSONB) |
| `unsigned_text` | канонический текст, который нужно подписать |
| `status` | `pending` → `signed` → `applied` \| `rejected` |
| `signed_blob` | `{"signed_text": "...", "sig": "<base64>"}` |
| `error` | результат последней попытки применения |
| `created_by`, `created_at`, `applied_at` | аудит |

Сервер принимает подпись только если `signed_text` **побайтово совпадает** с
`unsigned_text` — это исключает подмену содержимого между формированием и
применением.

## Emergency-список

`unsigned_text` — UTF-8, поля через `\n`, последняя строка — JSON:

```
tgpwa-emergency-list-v1
<version>
<issued_at>
<expires_at>
<servers_json>
```

- `version` — десятичное число `1..2^31-1`, строго больше последней
  опубликованной версии (anti-rollback);
- `issued_at`, `expires_at` — `YYYY-MM-DDTHH:MM:SSZ`;
- `servers_json` — JSON-массив объектов серверов.

Подпись — Ed25519 над всем текстом (включая переводы строк), base64 от 64 байт.

## Discovery-документ

`unsigned_text` — компактный JSON:

```json
{"protocol_version":1,"updated_at":"2026-01-01T00:00:00Z",
 "endpoints":["https://license.example"],
 "delegations":[{"server_id":"...","signing_pubkey":"base64",
                 "valid_until":"...","scope":"license"}],
 "emergency_list":{...}|null,
 "revocations":{"seq":0,"items":[]}}
```

Подпись — Ed25519 над всем текстом; anti-rollback по `updated_at` (строго
новее последнего опубликованного).

## Инструмент `rootsign`

`rootsign` (приватный репозиторий, `tools/rootsign`) работает офлайн:

```sh
rootsign keygen --out root.key                 # seed (hex) + pubkey (base64), права 0600
rootsign sign --key root.key --in payload.txt  # → {"signed_text":"...","sig":"..."}
rootsign verify --pubkey <base64|hex> --in payload.txt --sig <base64>
```

`--sig-only` печатает только base64-подпись. Без `--in` текст читается из
stdin. Приватный seed зануляется в памяти после подписи.

## Проверка на сервере

При применении сервер:

1. требует `status ∈ {pending, signed}` и непустые `signed_text`/`sig`;
2. сверяет `signed_text` с `unsigned_text`;
3. декодирует base64-подпись (ровно 64 байта);
4. проверяет Ed25519 публичным root-ключом (`--root-pubkey`);
5. применяет через `tg_emergency_import` / `tg_discovery_import` с
   anti-rollback;
6. фиксирует `applied` либо текст ошибки (`bad_signature`, `bad_state`,
   `expired`, `bad_format`).

При ошибке операция остаётся в `signed`: подпись можно исправить или операцию
отменить (`rejected`).

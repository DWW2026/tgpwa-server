# deploy/user

Шаблоны для ручной установки пользовательского инстанса. Автоматически те же
действия выполняет [`install/install-server.sh`](../../install/install-server.sh).

## Состав

| Файл | Назначение |
|---|---|
| `Caddyfile` | TLS-терминация, обязательный mTLS (`client_auth require_and_verify`), reverse proxy на `127.0.0.1:8081`, `flush_interval -1` для WS |
| `tgpwa-server.service` | systemd unit с `LimitMEMLOCK=infinity`, `ProtectSystem=strict`, `StateDirectory=tgpwa`, `UMask=0077` |

## Ручная установка

1. Создать пользователя и каталоги:

   ```sh
   useradd --system --home-dir /opt/tgpwa --shell /usr/sbin/nologin tgpwa
   install -d -m 0755 /opt/tgpwa/bin /opt/tgpwa/web
   install -d -m 0700 -o tgpwa -g tgpwa /var/lib/tgpwa
   install -d -m 0700 /etc/tgpwa /etc/tgpwa/pki
   ```

2. Установить бинарь и PWA:

   ```sh
   install -m 0755 build/bin/tgpwa-server /opt/tgpwa/bin/
   cp -a web/. /opt/tgpwa/web/
   install -m 0755 tools/tgpwa-cert tools/tgpwa-mobileconfig tools/tgpwa-doctor \
     /usr/local/bin/
   ```

3. Сгенерировать PKI и клиентский профиль:

   ```sh
   tgpwa-cert init --dir /etc/tgpwa/pki --domain tg.example.com
   tgpwa-cert client --dir /etc/tgpwa/pki --name phone --password '<пароль>'
   tgpwa-mobileconfig --p12 /etc/tgpwa/pki/clients/phone.p12 --password '<пароль>' \
     --name phone --domain tg.example.com --ca /etc/tgpwa/pki/client-ca.pem \
     --out /var/lib/tgpwa/clients/phone.mobileconfig \
     --qr /var/lib/tgpwa/clients/phone.png
   ```

4. Записать `/etc/tgpwa/server.conf` (пример — в README репозитория), установить
   unit и Caddyfile:

   ```sh
   install -m 0644 deploy/user/tgpwa-server.service /etc/systemd/system/
   install -m 0644 deploy/user/Caddyfile /etc/caddy/Caddyfile
   systemctl daemon-reload
   systemctl enable --now tgpwa-server caddy
   ```

5. Проверить:

   ```sh
   curl -fsS http://127.0.0.1:8081/healthz
   tgpwa-doctor
   journalctl -u tgpwa-server -f
   ```

## Caddy и mTLS

`Caddyfile` использует переменные `{$TGPWA_DOMAIN}` и `{$TGPWA_ACME_EMAIL}`.
Задайте их через systemd drop-in:

```ini
# /etc/systemd/system/caddy.service.d/tgpwa.conf
[Service]
Environment=TGPWA_DOMAIN=tg.example.com
Environment=TGPWA_ACME_EMAIL=admin@example.com
```

`trust_pool file /etc/tgpwa/pki/client-ca.pem` — клиентский CA, выпущенный
`tgpwa-cert init`. Клиент без валидного сертификата не проходит TLS-рукопожатие.

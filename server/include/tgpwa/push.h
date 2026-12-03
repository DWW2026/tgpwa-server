/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_PUSH_H
#define TGPWA_PUSH_H

#include "tgpwa/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Web Push (VAPID + aes128gcm).
 *
 * Сервер хранит VAPID-ключ (P-256) и подписки браузеров. На новое входящее
 * сообщение фоновый поток отправляет зашифрованный POST на push-endpoint.
 * Сеть и TLS не блокируют epoll-поток: задания складываются в очередь.
 *
 * Подписки живут в RAM: после рестарта PWA переподписывается при следующем
 * открытии. Endpoint и ключи подписки не логируются. */

#define TG_PUSH_MAX_SUBS 64u
#define TG_PUSH_ENDPOINT_MAX 512u
#define TG_PUSH_PAYLOAD_MAX 2048u
#define TG_PUSH_QUEUE_MAX 32u

typedef struct tg_push tg_push_t;

/* vapid_key_path — файл с 32 сырыми байтами приватного ключа P-256.
 * NULL — сгенерировать временный ключ (подписки не переживут рестарт).
 * subject — VAPID sub, обычно "mailto:admin@example.com". */
tg_push_t *tg_push_create(const char *vapid_key_path, const char *subject);
void tg_push_destroy(tg_push_t *push);

bool tg_push_enabled(const tg_push_t *push);
const char *tg_push_public_key(const tg_push_t *push);
/* Сырой несжатый публичный ключ P-256 (65 байт). */
size_t tg_push_public_key_raw(const tg_push_t *push, uint8_t out[65]);

/* JSON подписки браузера: {"endpoint":"https://…","keys":{"p256dh":"…","auth":"…"}}. */
tg_status_t tg_push_add_subscription(tg_push_t *push, const char *json, size_t len);
tg_status_t tg_push_remove_subscription(tg_push_t *push, const char *endpoint);

/* Разбирает updateNewMessage и ставит push в очередь для входящих текстовых
 * сообщений. Не блокирует вызывающий поток. */
void tg_push_on_message(tg_push_t *push, const char *json, size_t len);

/* Ниже — примитивы для тестов. */
tg_status_t tg_push_encrypt(const uint8_t ua_pub[65], const uint8_t auth[16],
                            const uint8_t *payload, size_t len, uint8_t *out, size_t out_size,
                            size_t *out_len);
tg_status_t tg_push_vapid_jwt(const tg_push_t *push, const char *audience, int64_t now,
                              char *out, size_t out_size);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_PUSH_H */

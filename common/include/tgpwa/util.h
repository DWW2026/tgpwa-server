/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_UTIL_H
#define TGPWA_UTIL_H

#include "tgpwa/common.h"

#ifdef __cplusplus
extern "C" {
#endif

uint64_t tg_now_ms(void);
uint64_t tg_now_mono_ms(void);

/* Только десятичные цифры, без знака, с проверкой переполнения. */
bool tg_parse_u64(tg_str_t s, uint64_t *out);

tg_status_t tg_hex_encode(const uint8_t *in, size_t len, char *out, size_t out_size);
tg_status_t tg_hex_decode(tg_str_t in, uint8_t *out, size_t out_size, size_t *out_len);

tg_status_t tg_base64_encode(const uint8_t *in, size_t len, char *out, size_t out_size);
tg_status_t tg_base64_decode(tg_str_t in, uint8_t *out, size_t out_size, size_t *out_len);

tg_status_t tg_sha256(const void *data, size_t len, uint8_t out[32]);
tg_status_t tg_sha256_hex(const void *data, size_t len, char out[65]);

/* HMAC-SHA256 (RFC 2104). Ключ и данные произвольной длины (NULL допустим
 * только при нулевой длине). Используется для подписи вебхуков провайдера. */
tg_status_t tg_hmac_sha256(const void *key, size_t key_len, const void *data, size_t data_len,
                           uint8_t out[32]);

bool tg_constant_time_eq(const void *a, const void *b, size_t len);
tg_status_t tg_random_bytes(void *out, size_t len);

/* Защита от path traversal: путь должен быть абсолютным, без "..", "//",
 * управляющих символов, обратных слэшей, '%', '?' и '#'. */
bool tg_path_is_safe(tg_str_t path);

/* Как strlcpy: всегда завершает нулём, возвращает длину источника. */
size_t tg_strlcpy(char *dst, const char *src, size_t dst_size);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_UTIL_H */

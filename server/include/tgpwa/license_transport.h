/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_LICENSE_TRANSPORT_H
#define TGPWA_LICENSE_TRANSPORT_H

#include "tgpwa/common.h"
#include "tgpwa/license_client.h"

#ifdef __cplusplus
extern "C" {
#endif

/* HTTPS-транспорт для клиента лицензий: TLS 1.2+, проверка сертификата
 * сервера по CA, mTLS клиентским сертификатом, опциональный пиннинг SPKI.
 * Конфиг передаётся как user-контекст tg_license_transport_fn. */

#define TG_LICENSE_PATH_MAX 512u
#define TG_LICENSE_SPKI_HEX_LEN 65u

typedef struct {
    char ca_file[TG_LICENSE_PATH_MAX];   /* пусто — системные trust store */
    char cert_file[TG_LICENSE_PATH_MAX]; /* клиентский сертификат (PEM) */
    char key_file[TG_LICENSE_PATH_MAX];  /* ключ клиентского сертификата (PEM) */
    char pinned_spki_sha256[TG_LICENSE_SPKI_HEX_LEN]; /* пусто — без пиннинга */
    int timeout_ms;
} tg_license_https_config_t;

void tg_license_https_config_init(tg_license_https_config_t *cfg);

tg_status_t tg_license_https_transport(void *user, const char *method, const char *url,
                                       const char *content_type, const uint8_t *body,
                                       size_t body_len, char *resp, size_t resp_size,
                                       size_t *resp_len);

/* sha256 от DER клиентского сертификата (PEM на входе) — это `cert_sha256`,
 * который сервер лицензий сопоставляет с mTLS-отпечатком. */
tg_status_t tg_license_https_cert_fingerprint(const char *cert_file,
                                              char out[TG_LICENSE_CERT_HEX_LEN]);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_LICENSE_TRANSPORT_H */

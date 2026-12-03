/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_WS_H
#define TGPWA_WS_H

#include "tgpwa/common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TG_WS_ACCEPT_KEY_LEN 28u /* base64 от 20 байт sha1 */

typedef enum {
    TG_WS_OP_CONTINUATION = 0x0,
    TG_WS_OP_TEXT = 0x1,
    TG_WS_OP_BINARY = 0x2,
    TG_WS_OP_CLOSE = 0x8,
    TG_WS_OP_PING = 0x9,
    TG_WS_OP_PONG = 0xa
} tg_ws_opcode_t;

typedef enum {
    TG_WS_RESULT_OK = 0,
    TG_WS_RESULT_INCOMPLETE,
    TG_WS_RESULT_ERROR,
    TG_WS_RESULT_TOO_BIG
} tg_ws_result_t;

typedef struct {
    tg_ws_opcode_t opcode;
    bool fin;
    uint8_t *payload; /* внутри буфера buf, уже размаскирован */
    size_t payload_len;
    size_t consumed; /* сколько байт buf занял фрейм */
} tg_ws_frame_t;

/* Разбирает один фрейм из buf. Буфер должен быть изменяемым: маска снимается
 * на месте. require_mask=true для серверной стороны (клиент обязан маскировать).
 *
 * Отклоняет: RSV != 0, неизвестный opcode, немаркированные/маркированные
 * не с той стороны, фрагментированные управляющие кадры, payload > 125
 * для управляющих, неканоническую длину, payload > max_payload. */
tg_ws_result_t tg_ws_parse_frame(tg_ws_frame_t *out, uint8_t *buf, size_t len, size_t max_payload,
                                 bool require_mask);

/* Sec-WebSocket-Accept из Sec-WebSocket-Key (RFC 6455, 4.2.2).
 * out — минимум 29 байт (28 + NUL). */
tg_status_t tg_ws_accept_key(tg_str_t client_key, char out[TG_WS_ACCEPT_KEY_LEN + 1u]);

/* Собирает серверный (немаскированный) фрейм в out.
 * Возвращает TG_ERR_TOOBIG, если out_size меньше нужного. */
tg_status_t tg_ws_build_frame(uint8_t *out, size_t out_size, tg_ws_opcode_t opcode, bool fin,
                              const void *payload, size_t payload_len, size_t *out_len);

/* Код закрытия по умолчанию для протокольных нарушений. */
uint16_t tg_ws_close_code_for_error(tg_ws_result_t result);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_WS_H */

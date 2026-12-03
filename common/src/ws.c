/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/ws.h"

#include <openssl/evp.h>
#include <string.h>

#include "tgpwa/util.h"

static const char k_ws_guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

static bool opcode_valid(unsigned opcode)
{
    switch (opcode) {
    case TG_WS_OP_CONTINUATION:
    case TG_WS_OP_TEXT:
    case TG_WS_OP_BINARY:
    case TG_WS_OP_CLOSE:
    case TG_WS_OP_PING:
    case TG_WS_OP_PONG:
        return true;
    default:
        return false;
    }
}

static bool opcode_is_control(unsigned opcode)
{
    return (opcode & 0x8u) != 0;
}

tg_ws_result_t tg_ws_parse_frame(tg_ws_frame_t *out, uint8_t *buf, size_t len, size_t max_payload,
                                 bool require_mask)
{
    if (out == NULL || buf == NULL) {
        return TG_WS_RESULT_ERROR;
    }
    memset(out, 0, sizeof(*out));

    if (len < 2u) {
        return TG_WS_RESULT_INCOMPLETE;
    }

    const uint8_t b0 = buf[0];
    const uint8_t b1 = buf[1];

    if ((b0 & 0x70u) != 0) {
        return TG_WS_RESULT_ERROR; /* RSV без согласованных расширений */
    }
    const unsigned opcode = b0 & 0x0fu;
    if (!opcode_valid(opcode)) {
        return TG_WS_RESULT_ERROR;
    }

    const bool fin = (b0 & 0x80u) != 0;
    const bool masked = (b1 & 0x80u) != 0;
    if (masked != require_mask) {
        return TG_WS_RESULT_ERROR;
    }

    size_t payload_len = (size_t)(b1 & 0x7fu);
    size_t pos = 2u;

    if (payload_len == 126u) {
        if (len < pos + 2u) {
            return TG_WS_RESULT_INCOMPLETE;
        }
        payload_len = ((size_t)buf[pos] << 8) | (size_t)buf[pos + 1u];
        pos += 2u;
        if (payload_len < 126u) {
            return TG_WS_RESULT_ERROR; /* неканоническая длина */
        }
    } else if (payload_len == 127u) {
        if (len < pos + 8u) {
            return TG_WS_RESULT_INCOMPLETE;
        }
        if ((buf[pos] & 0x80u) != 0) {
            return TG_WS_RESULT_ERROR; /* старший бит запрещён */
        }
        uint64_t big = 0;
        for (size_t i = 0; i < 8u; i++) {
            big = (big << 8) | (uint64_t)buf[pos + i];
        }
        pos += 8u;
        if (big < 65536u) {
            return TG_WS_RESULT_ERROR; /* неканоническая длина */
        }
        if (big > (uint64_t)SIZE_MAX) {
            return TG_WS_RESULT_TOO_BIG;
        }
        payload_len = (size_t)big;
    }

    if (opcode_is_control(opcode)) {
        if (!fin || payload_len > 125u) {
            return TG_WS_RESULT_ERROR;
        }
    }

    if (payload_len > max_payload) {
        return TG_WS_RESULT_TOO_BIG;
    }

    uint8_t mask[4] = { 0, 0, 0, 0 };
    if (masked) {
        if (len < pos + 4u) {
            return TG_WS_RESULT_INCOMPLETE;
        }
        memcpy(mask, buf + pos, sizeof(mask));
        pos += 4u;
    }

    if (len < pos + payload_len) {
        return TG_WS_RESULT_INCOMPLETE;
    }

    uint8_t *payload = buf + pos;
    if (masked) {
        for (size_t i = 0; i < payload_len; i++) {
            payload[i] ^= mask[i & 3u];
        }
    }

    out->opcode = (tg_ws_opcode_t)opcode;
    out->fin = fin;
    out->payload = payload;
    out->payload_len = payload_len;
    out->consumed = pos + payload_len;
    return TG_WS_RESULT_OK;
}

tg_status_t tg_ws_accept_key(tg_str_t client_key, char out[TG_WS_ACCEPT_KEY_LEN + 1u])
{
    if (client_key.data == NULL || client_key.len == 0 || out == NULL) {
        return TG_ERR_INVAL;
    }
    if (client_key.len > 64u) {
        return TG_ERR_INVAL;
    }

    uint8_t joined[64u + sizeof(k_ws_guid)];
    const size_t guid_len = sizeof(k_ws_guid) - 1u;
    memcpy(joined, client_key.data, client_key.len);
    memcpy(joined + client_key.len, k_ws_guid, guid_len);

    uint8_t digest[20];
    unsigned int digest_len = 0;
    if (EVP_Digest(joined, client_key.len + guid_len, digest, &digest_len, EVP_sha1(), NULL) != 1 ||
        digest_len != sizeof(digest)) {
        return TG_ERR_IO;
    }

    return tg_base64_encode(digest, sizeof(digest), out, TG_WS_ACCEPT_KEY_LEN + 1u);
}

tg_status_t tg_ws_build_frame(uint8_t *out, size_t out_size, tg_ws_opcode_t opcode, bool fin,
                              const void *payload, size_t payload_len, size_t *out_len)
{
    if (out == NULL || out_len == NULL || (payload == NULL && payload_len != 0)) {
        return TG_ERR_INVAL;
    }
    if (!opcode_valid((unsigned)opcode)) {
        return TG_ERR_INVAL;
    }
    if (opcode_is_control((unsigned)opcode) && (!fin || payload_len > 125u)) {
        return TG_ERR_INVAL;
    }

    size_t header_len = 2u;
    if (payload_len >= 65536u) {
        header_len += 8u;
    } else if (payload_len >= 126u) {
        header_len += 2u;
    }
    if (out_size < header_len + payload_len) {
        return TG_ERR_TOOBIG;
    }

    out[0] = (uint8_t)((fin ? 0x80u : 0u) | (uint8_t)opcode);
    if (payload_len >= 65536u) {
        out[1] = 127u;
        uint64_t big = (uint64_t)payload_len;
        for (size_t i = 0; i < 8u; i++) {
            out[2u + i] = (uint8_t)((big >> (56u - 8u * i)) & 0xffu);
        }
    } else if (payload_len >= 126u) {
        out[1] = 126u;
        out[2] = (uint8_t)((payload_len >> 8) & 0xffu);
        out[3] = (uint8_t)(payload_len & 0xffu);
    } else {
        out[1] = (uint8_t)payload_len;
    }

    if (payload_len > 0) {
        memcpy(out + header_len, payload, payload_len);
    }
    *out_len = header_len + payload_len;
    return TG_OK;
}

uint16_t tg_ws_close_code_for_error(tg_ws_result_t result)
{
    switch (result) {
    case TG_WS_RESULT_TOO_BIG:
        return 1009u;
    case TG_WS_RESULT_ERROR:
    default:
        return 1002u;
    }
}

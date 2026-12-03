/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tgpwa/log.h"
#include "tgpwa/ws.h"

static int g_failures;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            g_failures++;                                                                          \
        }                                                                                          \
    } while (0)

static void test_accept_key(void)
{
    /* Пример из RFC 6455, раздел 1.3. */
    char out[TG_WS_ACCEPT_KEY_LEN + 1u];
    CHECK(tg_ws_accept_key(tg_str("dGhlIHNhbXBsZSBub25jZQ=="), out) == TG_OK);
    CHECK(strcmp(out, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") == 0);
    CHECK(tg_ws_accept_key(tg_str(""), out) == TG_ERR_INVAL);
}

static void test_server_frame_roundtrip(void)
{
    uint8_t frame[64];
    size_t frame_len = 0;
    CHECK(tg_ws_build_frame(frame, sizeof(frame), TG_WS_OP_TEXT, true, "Hello", 5, &frame_len) ==
          TG_OK);
    CHECK(frame_len == 7);
    CHECK(frame[0] == 0x81);
    CHECK(frame[1] == 0x05);
    CHECK(memcmp(frame + 2, "Hello", 5) == 0);

    tg_ws_frame_t parsed;
    CHECK(tg_ws_parse_frame(&parsed, frame, frame_len, TG_MAX_WS_FRAME_BYTES, false) ==
          TG_WS_RESULT_OK);
    CHECK(parsed.opcode == TG_WS_OP_TEXT);
    CHECK(parsed.fin);
    CHECK(parsed.payload_len == 5 && memcmp(parsed.payload, "Hello", 5) == 0);
    CHECK(parsed.consumed == frame_len);

    /* Второй фрейм следом: consumed позволяет разобрать поток. */
    uint8_t two[128];
    size_t len1 = 0;
    size_t len2 = 0;
    CHECK(tg_ws_build_frame(two, sizeof(two), TG_WS_OP_PING, true, "p", 1, &len1) == TG_OK);
    CHECK(tg_ws_build_frame(two + len1, sizeof(two) - len1, TG_WS_OP_PONG, true, "q", 1, &len2) ==
          TG_OK);
    CHECK(tg_ws_parse_frame(&parsed, two, len1 + len2, TG_MAX_WS_FRAME_BYTES, false) ==
          TG_WS_RESULT_OK);
    CHECK(parsed.consumed == len1);
    CHECK(tg_ws_parse_frame(&parsed, two + len1, len2, TG_MAX_WS_FRAME_BYTES, false) ==
          TG_WS_RESULT_OK);
    CHECK(parsed.opcode == TG_WS_OP_PONG);
}

static size_t make_client_frame(uint8_t *out, unsigned opcode, bool fin, const void *payload,
                                size_t payload_len, const uint8_t mask[4])
{
    out[0] = (uint8_t)((fin ? 0x80u : 0u) | (opcode & 0x0fu));
    if (payload_len < 126u) {
        out[1] = (uint8_t)(0x80u | payload_len);
        memcpy(out + 2, mask, 4);
        for (size_t i = 0; i < payload_len; i++) {
            out[6u + i] = ((const uint8_t *)payload)[i] ^ mask[i & 3u];
        }
        return 6u + payload_len;
    }
    out[1] = 0x80u | 126u;
    out[2] = (uint8_t)((payload_len >> 8) & 0xffu);
    out[3] = (uint8_t)(payload_len & 0xffu);
    memcpy(out + 4, mask, 4);
    for (size_t i = 0; i < payload_len; i++) {
        out[8u + i] = ((const uint8_t *)payload)[i] ^ mask[i & 3u];
    }
    return 8u + payload_len;
}

static void test_client_frame(void)
{
    static const uint8_t mask[4] = { 0x37, 0xfa, 0x21, 0x3d };
    uint8_t frame[256];
    const size_t len = make_client_frame(frame, TG_WS_OP_TEXT, true, "Hello", 5, mask);
    CHECK(len == 11);

    tg_ws_frame_t parsed;
    CHECK(tg_ws_parse_frame(&parsed, frame, len, TG_MAX_WS_FRAME_BYTES, true) == TG_WS_RESULT_OK);
    CHECK(parsed.payload_len == 5 && memcmp(parsed.payload, "Hello", 5) == 0);

    /* Фрагментация: fin=false доходит до прикладного слоя. */
    const size_t frag_len = make_client_frame(frame, TG_WS_OP_TEXT, false, "ab", 2, mask);
    CHECK(tg_ws_parse_frame(&parsed, frame, frag_len, TG_MAX_WS_FRAME_BYTES, true) ==
          TG_WS_RESULT_OK);
    CHECK(!parsed.fin);
    CHECK(parsed.payload_len == 2);

    /* Продолжение фрагмента. */
    const size_t cont_len = make_client_frame(frame, TG_WS_OP_CONTINUATION, true, "cd", 2, mask);
    CHECK(tg_ws_parse_frame(&parsed, frame, cont_len, TG_MAX_WS_FRAME_BYTES, true) ==
          TG_WS_RESULT_OK);
    CHECK(parsed.opcode == TG_WS_OP_CONTINUATION);
}

static void test_rejects(void)
{
    static const uint8_t mask[4] = { 1, 2, 3, 4 };
    uint8_t frame[512];
    tg_ws_frame_t parsed;

    /* Клиент без маски при require_mask=true. */
    size_t len = 0;
    CHECK(tg_ws_build_frame(frame, sizeof(frame), TG_WS_OP_TEXT, true, "x", 1, &len) == TG_OK);
    CHECK(tg_ws_parse_frame(&parsed, frame, len, TG_MAX_WS_FRAME_BYTES, true) ==
          TG_WS_RESULT_ERROR);

    /* Серверный фрейм с маской при require_mask=false. */
    len = make_client_frame(frame, TG_WS_OP_TEXT, true, "x", 1, mask);
    CHECK(tg_ws_parse_frame(&parsed, frame, len, TG_MAX_WS_FRAME_BYTES, false) ==
          TG_WS_RESULT_ERROR);

    /* RSV-биты. */
    len = make_client_frame(frame, TG_WS_OP_TEXT, true, "x", 1, mask);
    frame[0] |= 0x40u;
    CHECK(tg_ws_parse_frame(&parsed, frame, len, TG_MAX_WS_FRAME_BYTES, true) ==
          TG_WS_RESULT_ERROR);
    frame[0] &= (uint8_t)~0x40u;

    /* Неизвестный opcode 0x3. */
    len = make_client_frame(frame, 0x3, true, "x", 1, mask);
    CHECK(tg_ws_parse_frame(&parsed, frame, len, TG_MAX_WS_FRAME_BYTES, true) ==
          TG_WS_RESULT_ERROR);

    /* Управляющий фрейм с payload > 125. */
    uint8_t big_payload[126];
    memset(big_payload, 'p', sizeof(big_payload));
    len = make_client_frame(frame, TG_WS_OP_PING, true, big_payload, sizeof(big_payload), mask);
    CHECK(tg_ws_parse_frame(&parsed, frame, len, TG_MAX_WS_FRAME_BYTES, true) ==
          TG_WS_RESULT_ERROR);

    /* Фрагментированный управляющий фрейм. */
    len = make_client_frame(frame, TG_WS_OP_PING, false, "p", 1, mask);
    CHECK(tg_ws_parse_frame(&parsed, frame, len, TG_MAX_WS_FRAME_BYTES, true) ==
          TG_WS_RESULT_ERROR);

    /* Превышение лимита max_payload. */
    static uint8_t huge[300];
    memset(huge, 'h', sizeof(huge));
    len = make_client_frame(frame, TG_WS_OP_BINARY, true, huge, sizeof(huge), mask);
    CHECK(tg_ws_parse_frame(&parsed, frame, len, 128, true) == TG_WS_RESULT_TOO_BIG);

    /* Неполный фрейм. */
    len = make_client_frame(frame, TG_WS_OP_TEXT, true, "abc", 3, mask);
    CHECK(tg_ws_parse_frame(&parsed, frame, 1, TG_MAX_WS_FRAME_BYTES, true) ==
          TG_WS_RESULT_INCOMPLETE);
    CHECK(tg_ws_parse_frame(&parsed, frame, len - 1, TG_MAX_WS_FRAME_BYTES, true) ==
          TG_WS_RESULT_INCOMPLETE);
}

static void test_non_canonical_length(void)
{
    static const uint8_t mask[4] = { 9, 9, 9, 9 };
    uint8_t frame[32];
    /* length=5, закодированная через 126 — запрещено. */
    frame[0] = 0x81;
    frame[1] = 0x80u | 126u;
    frame[2] = 0x00;
    frame[3] = 0x05;
    memcpy(frame + 4, mask, 4);
    for (int i = 0; i < 5; i++) {
        frame[8 + i] = (uint8_t)('a' ^ mask[i & 3]);
    }
    tg_ws_frame_t parsed;
    CHECK(tg_ws_parse_frame(&parsed, frame, 13, TG_MAX_WS_FRAME_BYTES, true) == TG_WS_RESULT_ERROR);

    /* 8-байтовая длина со значением < 65536 — запрещено. */
    frame[1] = 0x80u | 127u;
    memset(frame + 2, 0, 8);
    frame[9] = 5;
    memcpy(frame + 10, mask, 4);
    for (int i = 0; i < 5; i++) {
        frame[14 + i] = (uint8_t)('b' ^ mask[i & 3]);
    }
    CHECK(tg_ws_parse_frame(&parsed, frame, 19, TG_MAX_WS_FRAME_BYTES, true) == TG_WS_RESULT_ERROR);
}

static void test_close_codes(void)
{
    CHECK(tg_ws_close_code_for_error(TG_WS_RESULT_TOO_BIG) == 1009u);
    CHECK(tg_ws_close_code_for_error(TG_WS_RESULT_ERROR) == 1002u);

    /* Слишком большой буфер для сборки. */
    uint8_t small[4];
    size_t out_len = 0;
    CHECK(tg_ws_build_frame(small, sizeof(small), TG_WS_OP_TEXT, true, "hello", 5, &out_len) ==
          TG_ERR_TOOBIG);
    CHECK(tg_ws_build_frame(small, sizeof(small), TG_WS_OP_PING, true, NULL, 200, &out_len) ==
          TG_ERR_INVAL);
}

int main(void)
{
    tg_log_set_level(TG_LOG_LEVEL_ERROR);

    test_accept_key();
    test_server_frame_roundtrip();
    test_client_frame();
    test_rejects();
    test_non_canonical_length();
    test_close_codes();

    if (g_failures != 0) {
        (void)fprintf(stderr, "%d failure(s)\n", g_failures);
        return EXIT_FAILURE;
    }
    (void)printf("all ws tests passed\n");
    return EXIT_SUCCESS;
}

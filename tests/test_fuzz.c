/* SPDX-License-Identifier: AGPL-3.0-only */
/* Детерминированный fuzz-smoke для HTTP/WS-парсеров: без libFuzzer, но
 * гоняет случайные и мутированные входы под ASan/UBSan в CI. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "tgpwa/http.h"
#include "tgpwa/ws.h"

#define ITERATIONS 20000u
#define MAX_INPUT 1024u

static uint64_t g_rng = 0x9e3779b97f4a7c15ull;

static uint32_t next_rand(void)
{
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 7;
    g_rng ^= g_rng << 17;
    return (uint32_t)(g_rng >> 16);
}

static void fill_random(uint8_t *buf, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        buf[i] = (uint8_t)(next_rand() & 0xffu);
    }
}

static void exercise_http(const uint8_t *data, size_t len)
{
    tg_http_request_t req;
    memset(&req, 0, sizeof(req));
    size_t consumed = 0;
    (void)tg_http_parse_request(&req, (const char *)data, len, &consumed);
    if (consumed > len) {
        (void)fprintf(stderr, "fuzz: consumed %zu > len %zu\n", consumed, len);
        __builtin_trap();
    }
}

static void exercise_ws(const uint8_t *data, size_t len)
{
    uint8_t copy[MAX_INPUT];
    if (len > sizeof(copy)) {
        return;
    }
    memcpy(copy, data, len);
    tg_ws_frame_t frame;
    memset(&frame, 0, sizeof(frame));
    (void)tg_ws_parse_frame(&frame, copy, len, 64u * 1024u, true);
    if (frame.consumed > len) {
        (void)fprintf(stderr, "fuzz: ws consumed %zu > len %zu\n", frame.consumed, len);
        __builtin_trap();
    }
}

int main(void)
{
    uint8_t buf[MAX_INPUT];

    for (unsigned i = 0; i < ITERATIONS; i++) {
        const size_t len = (size_t)(next_rand() % (MAX_INPUT + 1u));
        fill_random(buf, len);
        exercise_http(buf, len);
        exercise_ws(buf, len);
    }

    /* Мутации валидных запросов и фреймов: чаще задевают интересные ветки. */
    static const char http_seed[] = "GET /assets/app.js HTTP/1.1\r\nHost: example.test\r\n"
                                    "Connection: keep-alive\r\n\r\n";
    static const uint8_t ws_seed[] = {
        0x81, 0x85, 0x01, 0x02, 0x03, 0x04, 'h', 'e', 'l', 'l', 'o'
    };
    for (unsigned i = 0; i < ITERATIONS / 4u; i++) {
        size_t len = sizeof(http_seed) - 1u;
        memcpy(buf, http_seed, len);
        const size_t pos = (size_t)(next_rand() % len);
        buf[pos] = (uint8_t)(next_rand() & 0xffu);
        exercise_http(buf, len);

        len = sizeof(ws_seed);
        memcpy(buf, ws_seed, len);
        buf[(size_t)(next_rand() % len)] = (uint8_t)(next_rand() & 0xffu);
        exercise_ws(buf, len);
    }

    (void)printf("fuzz smoke: %u random + %u mutated inputs ok\n", ITERATIONS, ITERATIONS / 4u);
    return 0;
}

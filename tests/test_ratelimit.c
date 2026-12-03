/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdio.h>
#include <stdlib.h>

#include "tgpwa/log.h"
#include "tgpwa/ratelimit.h"

static int g_failures;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            g_failures++;                                                                          \
        }                                                                                          \
    } while (0)

static void test_bucket_basic(void)
{
    tg_rl_bucket_t bucket;
    tg_rl_init(&bucket, (tg_rl_config_t){ .capacity = 3.0, .refill_per_sec = 1.0 }, 0);

    CHECK(tg_rl_try_consume(&bucket, 1.0, 0));
    CHECK(tg_rl_try_consume(&bucket, 1.0, 0));
    CHECK(tg_rl_try_consume(&bucket, 1.0, 0));
    CHECK(!tg_rl_try_consume(&bucket, 1.0, 0));

    const uint64_t wait = tg_rl_retry_after_ms(&bucket, 1.0, 0);
    CHECK(wait >= 900 && wait <= 1100);

    /* Через секунду один токен восстановился. */
    CHECK(tg_rl_try_consume(&bucket, 1.0, 1000));
    CHECK(!tg_rl_try_consume(&bucket, 1.0, 1000));
}

static void test_bucket_caps_refill(void)
{
    tg_rl_bucket_t bucket;
    tg_rl_init(&bucket, (tg_rl_config_t){ .capacity = 2.0, .refill_per_sec = 10.0 }, 0);

    /* Долгий простой не должен накопить больше capacity. */
    CHECK(tg_rl_try_consume(&bucket, 2.0, 600000));
    CHECK(!tg_rl_try_consume(&bucket, 1.0, 600000));
}

static void test_bucket_cost(void)
{
    tg_rl_bucket_t bucket;
    tg_rl_init(&bucket, (tg_rl_config_t){ .capacity = 10.0, .refill_per_sec = 0.0 }, 0);

    CHECK(tg_rl_try_consume(&bucket, 0.0, 0));
    CHECK(tg_rl_try_consume(&bucket, 7.5, 0));
    CHECK(!tg_rl_try_consume(&bucket, 3.0, 0));
    CHECK(tg_rl_try_consume(&bucket, 2.5, 0));
    CHECK(!tg_rl_try_consume(&bucket, 0.1, 0));

    /* Нулевой refill: восстановления нет. */
    CHECK(tg_rl_retry_after_ms(&bucket, 1.0, 100000) == UINT64_MAX);

    /* Некорректные аргументы. */
    CHECK(!tg_rl_try_consume(NULL, 1.0, 0));
    CHECK(!tg_rl_try_consume(&bucket, -1.0, 0));
    CHECK(tg_rl_retry_after_ms(NULL, 1.0, 0) == 0);
}

static void test_bucket_clock_skew(void)
{
    tg_rl_bucket_t bucket;
    tg_rl_init(&bucket, (tg_rl_config_t){ .capacity = 5.0, .refill_per_sec = 1.0 }, 10000);
    CHECK(tg_rl_try_consume(&bucket, 5.0, 10000));
    /* Время «назад»: пополнения нет, но и падения нет. */
    CHECK(!tg_rl_try_consume(&bucket, 1.0, 5000));
}

static void test_daily(void)
{
    tg_rl_daily_t daily;
    tg_rl_daily_init(&daily, 2, 0);

    CHECK(tg_rl_daily_remaining(&daily, 0) == 2);
    CHECK(tg_rl_daily_consume(&daily, 0));
    CHECK(tg_rl_daily_consume(&daily, 10));
    CHECK(!tg_rl_daily_consume(&daily, 20));
    CHECK(tg_rl_daily_remaining(&daily, 20) == 0);

    /* Через сутки окно сбрасывается. */
    const uint64_t next_day = 24u * 60u * 60u * 1000u + 1u;
    CHECK(tg_rl_daily_remaining(&daily, next_day) == 2);
    CHECK(tg_rl_daily_consume(&daily, next_day));
    CHECK(tg_rl_daily_remaining(&daily, next_day) == 1);

    CHECK(!tg_rl_daily_consume(NULL, 0));
    CHECK(tg_rl_daily_remaining(NULL, 0) == 0);
}

int main(void)
{
    tg_log_set_level(TG_LOG_LEVEL_ERROR);

    test_bucket_basic();
    test_bucket_caps_refill();
    test_bucket_cost();
    test_bucket_clock_skew();
    test_daily();

    if (g_failures != 0) {
        (void)fprintf(stderr, "%d failure(s)\n", g_failures);
        return EXIT_FAILURE;
    }
    (void)printf("all ratelimit tests passed\n");
    return EXIT_SUCCESS;
}

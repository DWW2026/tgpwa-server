/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/ratelimit.h"

#define TG_RL_DAY_MS (24u * 60u * 60u * 1000u)

static void refill(tg_rl_bucket_t *bucket, uint64_t now_ms)
{
    if (now_ms <= bucket->last_ms) {
        return;
    }
    const double elapsed_s = (double)(now_ms - bucket->last_ms) / 1000.0;
    bucket->tokens += elapsed_s * bucket->config.refill_per_sec;
    if (bucket->tokens > bucket->config.capacity) {
        bucket->tokens = bucket->config.capacity;
    }
    bucket->last_ms = now_ms;
}

void tg_rl_init(tg_rl_bucket_t *bucket, tg_rl_config_t config, uint64_t now_ms)
{
    if (bucket == NULL) {
        return;
    }
    bucket->config = config;
    if (bucket->config.capacity < 0.0) {
        bucket->config.capacity = 0.0;
    }
    if (bucket->config.refill_per_sec < 0.0) {
        bucket->config.refill_per_sec = 0.0;
    }
    bucket->tokens = bucket->config.capacity;
    bucket->last_ms = now_ms;
}

bool tg_rl_try_consume(tg_rl_bucket_t *bucket, double cost, uint64_t now_ms)
{
    if (bucket == NULL || cost < 0.0) {
        return false;
    }
    refill(bucket, now_ms);
    if (bucket->tokens + 1e-9 < cost) {
        return false;
    }
    bucket->tokens -= cost;
    return true;
}

uint64_t tg_rl_retry_after_ms(const tg_rl_bucket_t *bucket, double cost, uint64_t now_ms)
{
    if (bucket == NULL || cost <= 0.0) {
        return 0;
    }

    tg_rl_bucket_t snapshot = *bucket;
    refill(&snapshot, now_ms);
    if (snapshot.tokens + 1e-9 >= cost) {
        return 0;
    }
    if (snapshot.config.refill_per_sec <= 0.0) {
        return UINT64_MAX; /* квота не восстановится без сброса */
    }

    const double missing = cost - snapshot.tokens;
    const double seconds = missing / snapshot.config.refill_per_sec;
    const double ms = seconds * 1000.0;
    if (ms >= (double)UINT64_MAX) {
        return UINT64_MAX;
    }
    const uint64_t rounded = (uint64_t)(ms + 0.999);
    return (rounded == 0) ? 1u : rounded;
}

void tg_rl_daily_init(tg_rl_daily_t *daily, uint32_t limit, uint64_t now_ms)
{
    if (daily == NULL) {
        return;
    }
    daily->window_start_ms = now_ms;
    daily->used = 0;
    daily->limit = limit;
}

static void daily_roll(tg_rl_daily_t *daily, uint64_t now_ms)
{
    if (now_ms < daily->window_start_ms ||
        (now_ms - daily->window_start_ms) >= TG_RL_DAY_MS) {
        daily->window_start_ms = now_ms;
        daily->used = 0;
    }
}

bool tg_rl_daily_consume(tg_rl_daily_t *daily, uint64_t now_ms)
{
    if (daily == NULL) {
        return false;
    }
    daily_roll(daily, now_ms);
    if (daily->used >= daily->limit) {
        return false;
    }
    daily->used++;
    return true;
}

uint32_t tg_rl_daily_remaining(const tg_rl_daily_t *daily, uint64_t now_ms)
{
    if (daily == NULL) {
        return 0;
    }
    tg_rl_daily_t snapshot = *daily;
    daily_roll(&snapshot, now_ms);
    return (snapshot.used >= snapshot.limit) ? 0u : (snapshot.limit - snapshot.used);
}

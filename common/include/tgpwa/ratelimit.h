/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_RATELIMIT_H
#define TGPWA_RATELIMIT_H

#include "tgpwa/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Token bucket: capacity — всплеск, refill_per_sec — устойчивая скорость.
 * Время передаётся снаружи (монотонные мс), чтобы лимитер был тестируемым
 * и не зависел от системных часов. Не потокобезопасен: один экземпляр на поток. */

typedef struct {
    double capacity;
    double refill_per_sec;
} tg_rl_config_t;

typedef struct {
    tg_rl_config_t config;
    double tokens;
    uint64_t last_ms;
} tg_rl_bucket_t;

void tg_rl_init(tg_rl_bucket_t *bucket, tg_rl_config_t config, uint64_t now_ms);

/* Списывает cost токенов, если хватает. Иначе возвращает false и не меняет состояние. */
bool tg_rl_try_consume(tg_rl_bucket_t *bucket, double cost, uint64_t now_ms);

/* Сколько мс ждать до появления cost токенов (0 — можно прямо сейчас). */
uint64_t tg_rl_retry_after_ms(const tg_rl_bucket_t *bucket, double cost, uint64_t now_ms);

/* Суточная квота с окном в 24 часа от первого списания. */
typedef struct {
    uint64_t window_start_ms;
    uint32_t used;
    uint32_t limit;
} tg_rl_daily_t;

void tg_rl_daily_init(tg_rl_daily_t *daily, uint32_t limit, uint64_t now_ms);
bool tg_rl_daily_consume(tg_rl_daily_t *daily, uint64_t now_ms);
uint32_t tg_rl_daily_remaining(const tg_rl_daily_t *daily, uint64_t now_ms);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_RATELIMIT_H */

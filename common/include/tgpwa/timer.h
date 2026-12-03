/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_TIMER_H
#define TGPWA_TIMER_H

#include "tgpwa/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* timerfd-обёртки: все таймеры сервера живут в одном epoll-цикле. */

int tg_timerfd_create(void);
tg_status_t tg_timerfd_arm(int fd, uint64_t after_ms);
tg_status_t tg_timerfd_arm_periodic(int fd, uint64_t period_ms);
tg_status_t tg_timerfd_disarm(int fd);
void tg_timerfd_drain(int fd);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_TIMER_H */

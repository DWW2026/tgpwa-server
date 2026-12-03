/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/timer.h"

#include <errno.h>
#include <string.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

int tg_timerfd_create(void)
{
    return timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
}

static tg_status_t arm(int fd, uint64_t value_ms, uint64_t interval_ms)
{
    if (fd < 0) {
        return TG_ERR_INVAL;
    }
    struct itimerspec spec;
    memset(&spec, 0, sizeof(spec));

    spec.it_value.tv_sec = (time_t)(value_ms / 1000u);
    spec.it_value.tv_nsec = (long)((value_ms % 1000u) * 1000000u);
    if (value_ms > 0 && spec.it_value.tv_sec == 0 && spec.it_value.tv_nsec == 0) {
        spec.it_value.tv_nsec = 1; /* «сейчас», но не «разряжен» */
    }

    spec.it_interval.tv_sec = (time_t)(interval_ms / 1000u);
    spec.it_interval.tv_nsec = (long)((interval_ms % 1000u) * 1000000u);

    if (timerfd_settime(fd, 0, &spec, NULL) != 0) {
        return TG_ERR_IO;
    }
    return TG_OK;
}

tg_status_t tg_timerfd_arm(int fd, uint64_t after_ms)
{
    return arm(fd, after_ms, 0);
}

tg_status_t tg_timerfd_arm_periodic(int fd, uint64_t period_ms)
{
    if (period_ms == 0) {
        return TG_ERR_INVAL;
    }
    return arm(fd, period_ms, period_ms);
}

tg_status_t tg_timerfd_disarm(int fd)
{
    return arm(fd, 0, 0);
}

void tg_timerfd_drain(int fd)
{
    if (fd < 0) {
        return;
    }
    uint64_t expirations = 0;
    ssize_t got;
    do {
        got = read(fd, &expirations, sizeof(expirations));
    } while (got < 0 && errno == EINTR);
    (void)got;
}

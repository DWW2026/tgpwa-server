/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_LOG_H
#define TGPWA_LOG_H

#include "tgpwa/common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    TG_LOG_LEVEL_TRACE = 0,
    TG_LOG_LEVEL_DEBUG,
    TG_LOG_LEVEL_INFO,
    TG_LOG_LEVEL_WARN,
    TG_LOG_LEVEL_ERROR,
    TG_LOG_LEVEL_FATAL,
    TG_LOG_LEVEL_OFF
} tg_log_level_t;

void tg_log_set_level(tg_log_level_t level);
tg_log_level_t tg_log_get_level(void);
tg_status_t tg_log_set_file(const char *path);
void tg_log_close(void);

void tg_log_emit(tg_log_level_t level, const char *file, int line, const char *func,
                 const char *fmt, ...) __attribute__((format(printf, 5, 6)));

#define TG_LOG_TRACE(...) tg_log_emit(TG_LOG_LEVEL_TRACE, __FILE__, __LINE__, __func__, __VA_ARGS__)
#define TG_LOG_DEBUG(...) tg_log_emit(TG_LOG_LEVEL_DEBUG, __FILE__, __LINE__, __func__, __VA_ARGS__)
#define TG_LOG_INFO(...) tg_log_emit(TG_LOG_LEVEL_INFO, __FILE__, __LINE__, __func__, __VA_ARGS__)
#define TG_LOG_WARN(...) tg_log_emit(TG_LOG_LEVEL_WARN, __FILE__, __LINE__, __func__, __VA_ARGS__)
#define TG_LOG_ERROR(...) tg_log_emit(TG_LOG_LEVEL_ERROR, __FILE__, __LINE__, __func__, __VA_ARGS__)
#define TG_LOG_FATAL(...) tg_log_emit(TG_LOG_LEVEL_FATAL, __FILE__, __LINE__, __func__, __VA_ARGS__)

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_LOG_H */

/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/log.h"

#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;
static tg_log_level_t g_log_level = TG_LOG_LEVEL_INFO;
static FILE *g_log_out;
static bool g_log_owns_out;

static const char *level_name(tg_log_level_t level)
{
    switch (level) {
    case TG_LOG_LEVEL_TRACE:
        return "TRACE";
    case TG_LOG_LEVEL_DEBUG:
        return "DEBUG";
    case TG_LOG_LEVEL_INFO:
        return "INFO ";
    case TG_LOG_LEVEL_WARN:
        return "WARN ";
    case TG_LOG_LEVEL_ERROR:
        return "ERROR";
    case TG_LOG_LEVEL_FATAL:
        return "FATAL";
    case TG_LOG_LEVEL_OFF:
    default:
        return "OFF  ";
    }
}

void tg_log_set_level(tg_log_level_t level)
{
    pthread_mutex_lock(&g_log_lock);
    g_log_level = level;
    pthread_mutex_unlock(&g_log_lock);
}

tg_log_level_t tg_log_get_level(void)
{
    pthread_mutex_lock(&g_log_lock);
    const tg_log_level_t level = g_log_level;
    pthread_mutex_unlock(&g_log_lock);
    return level;
}

tg_status_t tg_log_set_file(const char *path)
{
    if (path == NULL) {
        return TG_ERR_INVAL;
    }
    FILE *out = fopen(path, "a");
    if (out == NULL) {
        return TG_ERR_IO;
    }
    setvbuf(out, NULL, _IOLBF, 0);

    pthread_mutex_lock(&g_log_lock);
    if (g_log_owns_out && g_log_out != NULL) {
        fclose(g_log_out);
    }
    g_log_out = out;
    g_log_owns_out = true;
    pthread_mutex_unlock(&g_log_lock);
    return TG_OK;
}

void tg_log_close(void)
{
    pthread_mutex_lock(&g_log_lock);
    if (g_log_owns_out && g_log_out != NULL) {
        fclose(g_log_out);
    }
    g_log_out = NULL;
    g_log_owns_out = false;
    pthread_mutex_unlock(&g_log_lock);
}

void tg_log_emit(tg_log_level_t level, const char *file, int line, const char *func,
                 const char *fmt, ...)
{
    if (level < g_log_level || level == TG_LOG_LEVEL_OFF) {
        return;
    }

    struct timespec ts;
    (void)clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm_buf;
    (void)localtime_r(&ts.tv_sec, &tm_buf);

    char stamp[32];
    (void)strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%S", &tm_buf);

    const char *base = strrchr(file, '/');
    base = (base != NULL) ? base + 1 : file;

    va_list ap;
    va_start(ap, fmt);

    pthread_mutex_lock(&g_log_lock);
    FILE *out = (g_log_out != NULL) ? g_log_out : stderr;
    (void)fprintf(out, "%s.%03ldZ %-5s [%ld] %s:%d %s: ", stamp, ts.tv_nsec / 1000000L,
                  level_name(level), (long)syscall(SYS_gettid), base, line, func);
    (void)vfprintf(out, fmt, ap);
    (void)fputc('\n', out);
    (void)fflush(out);
    pthread_mutex_unlock(&g_log_lock);

    va_end(ap);
}

/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_CONFIG_H
#define TGPWA_CONFIG_H

#include "tgpwa/arena.h"
#include "tgpwa/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Простой INI-подобный конфиг:
 *
 *   # комментарий
 *   listen_host = 127.0.0.1
 *   listen_port = 8081
 *
 *   [license]
 *   url = https://lic.example.com:8443
 *
 * Ключи из секции получают префикс: license.url
 * Значения в двойных кавычках допускаются, кавычки снимаются.
 * Инлайн-комментарий начинается с # или ; после пробела.
 */

typedef struct {
    char *key;
    char *value;
} tg_config_entry_t;

typedef struct {
    tg_config_entry_t *items;
    size_t count;
    size_t cap;
    tg_arena_t arena;
    bool initialized;
} tg_config_t;

tg_status_t tg_config_init(tg_config_t *cfg);
tg_status_t tg_config_load(tg_config_t *cfg, const char *path);
tg_status_t tg_config_parse(tg_config_t *cfg, const char *data, size_t len, const char *source);

const char *tg_config_get(const tg_config_t *cfg, const char *key, const char *fallback);
tg_status_t tg_config_require(const tg_config_t *cfg, const char *key, const char **out);
bool tg_config_get_u64(const tg_config_t *cfg, const char *key, uint64_t fallback, uint64_t *out);
bool tg_config_get_bool(const tg_config_t *cfg, const char *key, bool fallback);
size_t tg_config_count(const tg_config_t *cfg);

void tg_config_free(tg_config_t *cfg);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_CONFIG_H */

/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/config.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tgpwa/log.h"
#include "tgpwa/util.h"

#define TG_CONFIG_MAX_FILE_BYTES (1024u * 1024u)
#define TG_CONFIG_MAX_LINE 4096u
#define TG_CONFIG_MAX_KEY 256u
#define TG_CONFIG_MAX_SECTION 64u

static bool key_char_ok(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' ||
           c == '.' || c == '-';
}

static char *trim_left(char *s)
{
    while (*s == ' ' || *s == '\t' || *s == '\r') {
        s++;
    }
    return s;
}

static void trim_right(char *s)
{
    size_t len = strlen(s);
    while (len > 0) {
        const char c = s[len - 1];
        if (c != ' ' && c != '\t' && c != '\r') {
            break;
        }
        s[--len] = '\0';
    }
}

static void strip_inline_comment(char *s)
{
    for (size_t i = 1; s[i] != '\0'; i++) {
        if ((s[i] == '#' || s[i] == ';') && (s[i - 1] == ' ' || s[i - 1] == '\t')) {
            s[i] = '\0';
            return;
        }
    }
}

static char *strip_quotes(char *s)
{
    const size_t len = strlen(s);
    if (len >= 2 && s[0] == '"' && s[len - 1] == '"') {
        s[len - 1] = '\0';
        return s + 1;
    }
    return s;
}

static bool key_exists(const tg_config_t *cfg, const char *key)
{
    for (size_t i = 0; i < cfg->count; i++) {
        if (strcmp(cfg->items[i].key, key) == 0) {
            return true;
        }
    }
    return false;
}

static tg_status_t config_set(tg_config_t *cfg, const char *key, const char *value)
{
    const size_t key_len = strlen(key);
    if (key_len == 0 || key_len >= TG_CONFIG_MAX_KEY) {
        return TG_ERR_INVAL;
    }
    for (size_t i = 0; i < key_len; i++) {
        if (!key_char_ok(key[i])) {
            return TG_ERR_INVAL;
        }
    }

    char *key_copy = tg_arena_strdup(&cfg->arena, key);
    char *value_copy = tg_arena_strdup(&cfg->arena, value);
    if (key_copy == NULL || value_copy == NULL) {
        return TG_ERR_NOMEM;
    }

    if (key_exists(cfg, key)) {
        for (size_t i = 0; i < cfg->count; i++) {
            if (strcmp(cfg->items[i].key, key) == 0) {
                TG_LOG_WARN("конфиг: дубликат ключа %s, используется последнее значение", key);
                cfg->items[i].value = value_copy;
                return TG_OK;
            }
        }
    }

    if (cfg->count == cfg->cap) {
        const size_t next = (cfg->cap == 0) ? 16 : cfg->cap * 2;
        tg_config_entry_t *grown = realloc(cfg->items, next * sizeof(*grown));
        if (grown == NULL) {
            return TG_ERR_NOMEM;
        }
        cfg->items = grown;
        cfg->cap = next;
    }

    cfg->items[cfg->count].key = key_copy;
    cfg->items[cfg->count].value = value_copy;
    cfg->count++;
    return TG_OK;
}

tg_status_t tg_config_init(tg_config_t *cfg)
{
    if (cfg == NULL) {
        return TG_ERR_INVAL;
    }
    memset(cfg, 0, sizeof(*cfg));
    const tg_status_t st = tg_arena_init(&cfg->arena, 8u * 1024u);
    if (st != TG_OK) {
        return st;
    }
    cfg->initialized = true;
    return TG_OK;
}

tg_status_t tg_config_parse(tg_config_t *cfg, const char *data, size_t len, const char *source)
{
    if (cfg == NULL || !cfg->initialized || data == NULL) {
        return TG_ERR_INVAL;
    }
    if (len > TG_CONFIG_MAX_FILE_BYTES) {
        TG_LOG_ERROR("конфиг %s слишком большой: %zu байт", source ? source : "<memory>", len);
        return TG_ERR_TOOBIG;
    }

    char section[TG_CONFIG_MAX_SECTION];
    section[0] = '\0';

    size_t pos = 0;
    unsigned line_no = 0;

    while (pos < len) {
        line_no++;
        size_t end = pos;
        while (end < len && data[end] != '\n') {
            end++;
        }
        const size_t line_len = end - pos;
        if (line_len >= TG_CONFIG_MAX_LINE) {
            TG_LOG_ERROR("конфиг %s:%u: строка длиннее %u байт", source ? source : "<memory>",
                         line_no, TG_CONFIG_MAX_LINE);
            return TG_ERR_TOOBIG;
        }

        char line[TG_CONFIG_MAX_LINE];
        memcpy(line, data + pos, line_len);
        line[line_len] = '\0';
        pos = (end < len) ? end + 1 : end;

        char *p = trim_left(line);
        trim_right(p);
        if (*p == '\0' || *p == '#' || *p == ';') {
            continue;
        }

        if (*p == '[') {
            char *close = strchr(p, ']');
            if (close == NULL) {
                TG_LOG_ERROR("конфиг %s:%u: незакрытая секция", source ? source : "<memory>",
                             line_no);
                return TG_ERR_FORMAT;
            }
            *close = '\0';
            const size_t sec_len = strlen(p + 1);
            if (sec_len == 0 || sec_len >= TG_CONFIG_MAX_SECTION) {
                TG_LOG_ERROR("конфиг %s:%u: недопустимая секция", source ? source : "<memory>",
                             line_no);
                return TG_ERR_FORMAT;
            }
            memcpy(section, p + 1, sec_len + 1);
            trim_right(section);
            continue;
        }

        char *eq = strchr(p, '=');
        if (eq == NULL) {
            TG_LOG_ERROR("конфиг %s:%u: ожидается key = value", source ? source : "<memory>",
                         line_no);
            return TG_ERR_FORMAT;
        }
        *eq = '\0';

        char *key = p;
        trim_right(key);
        char *value = trim_left(eq + 1);
        strip_inline_comment(value);
        trim_right(value);
        value = strip_quotes(value);

        char full_key[TG_CONFIG_MAX_KEY];
        int written = 0;
        if (section[0] != '\0') {
            written = snprintf(full_key, sizeof(full_key), "%s.%s", section, key);
        } else {
            written = snprintf(full_key, sizeof(full_key), "%s", key);
        }
        if (written < 0 || (size_t)written >= sizeof(full_key)) {
            TG_LOG_ERROR("конфиг %s:%u: ключ слишком длинный", source ? source : "<memory>",
                         line_no);
            return TG_ERR_TOOBIG;
        }

        const tg_status_t st = config_set(cfg, full_key, value);
        if (st != TG_OK) {
            TG_LOG_ERROR("конфиг %s:%u: не удалось сохранить %s (%s)", source ? source : "<memory>",
                         line_no, full_key, tg_status_str(st));
            return st;
        }
    }

    return TG_OK;
}

tg_status_t tg_config_load(tg_config_t *cfg, const char *path)
{
    if (cfg == NULL || !cfg->initialized || path == NULL) {
        return TG_ERR_INVAL;
    }

    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        TG_LOG_ERROR("конфиг %s: %s", path, strerror(errno));
        return TG_ERR_IO;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        (void)fclose(f);
        return TG_ERR_IO;
    }
    const long size = ftell(f);
    if (size < 0 || (unsigned long)size > TG_CONFIG_MAX_FILE_BYTES) {
        (void)fclose(f);
        TG_LOG_ERROR("конфиг %s: недопустимый размер", path);
        return TG_ERR_TOOBIG;
    }
    rewind(f);

    char *buf = malloc((size_t)size + 1u);
    if (buf == NULL) {
        (void)fclose(f);
        return TG_ERR_NOMEM;
    }
    const size_t got = fread(buf, 1, (size_t)size, f);
    (void)fclose(f);
    if (got != (size_t)size) {
        free(buf);
        TG_LOG_ERROR("конфиг %s: неполное чтение", path);
        return TG_ERR_IO;
    }

    const tg_status_t st = tg_config_parse(cfg, buf, got, path);
    free(buf);
    return st;
}

const char *tg_config_get(const tg_config_t *cfg, const char *key, const char *fallback)
{
    if (cfg == NULL || key == NULL) {
        return fallback;
    }
    for (size_t i = 0; i < cfg->count; i++) {
        if (strcmp(cfg->items[i].key, key) == 0) {
            return cfg->items[i].value;
        }
    }
    return fallback;
}

tg_status_t tg_config_require(const tg_config_t *cfg, const char *key, const char **out)
{
    const char *value = tg_config_get(cfg, key, NULL);
    if (value == NULL || value[0] == '\0') {
        return TG_ERR_INVAL;
    }
    if (out != NULL) {
        *out = value;
    }
    return TG_OK;
}

bool tg_config_get_u64(const tg_config_t *cfg, const char *key, uint64_t fallback, uint64_t *out)
{
    const char *value = tg_config_get(cfg, key, NULL);
    if (value == NULL) {
        if (out != NULL) {
            *out = fallback;
        }
        return false;
    }
    uint64_t parsed = 0;
    if (!tg_parse_u64(tg_str(value), &parsed)) {
        TG_LOG_WARN("конфиг: %s не является числом (%s)", key, value);
        if (out != NULL) {
            *out = fallback;
        }
        return false;
    }
    if (out != NULL) {
        *out = parsed;
    }
    return true;
}

bool tg_config_get_bool(const tg_config_t *cfg, const char *key, bool fallback)
{
    const char *value = tg_config_get(cfg, key, NULL);
    if (value == NULL) {
        return fallback;
    }
    if (strcmp(value, "1") == 0 || strcmp(value, "true") == 0 || strcmp(value, "yes") == 0 ||
        strcmp(value, "on") == 0) {
        return true;
    }
    if (strcmp(value, "0") == 0 || strcmp(value, "false") == 0 || strcmp(value, "no") == 0 ||
        strcmp(value, "off") == 0) {
        return false;
    }
    TG_LOG_WARN("конфиг: %s не является булевым (%s), используется %s", key, value,
                fallback ? "true" : "false");
    return fallback;
}

size_t tg_config_count(const tg_config_t *cfg)
{
    return (cfg != NULL) ? cfg->count : 0;
}

void tg_config_free(tg_config_t *cfg)
{
    if (cfg == NULL) {
        return;
    }
    free(cfg->items);
    cfg->items = NULL;
    cfg->count = 0;
    cfg->cap = 0;
    if (cfg->initialized) {
        tg_arena_destroy(&cfg->arena);
        cfg->initialized = false;
    }
}

/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tgpwa/log.h"
#include "tgpwa/template.h"

static int g_failures;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            g_failures++;                                                                          \
        }                                                                                          \
    } while (0)

typedef struct {
    const char *key;
    const char *value;
    bool truthy;
} entry_t;

typedef struct {
    const entry_t *entries;
    size_t count;
} lookup_ctx_t;

static bool lookup(void *ctx, const char *key, size_t key_len, tg_str_t *value, bool *truthy)
{
    const lookup_ctx_t *data = ctx;
    for (size_t i = 0; i < data->count; i++) {
        const char *candidate = data->entries[i].key;
        const size_t len = strlen(candidate);
        if (len == key_len && memcmp(candidate, key, len) == 0) {
            if (value != NULL) {
                *value = tg_str(data->entries[i].value);
            }
            if (truthy != NULL) {
                *truthy = data->entries[i].truthy;
            }
            return true;
        }
    }
    if (value != NULL) {
        *value = (tg_str_t){ NULL, 0 };
    }
    if (truthy != NULL) {
        *truthy = false;
    }
    return false;
}

/* Ожидаемые сущности собираются посимвольно, чтобы не зависеть от
 * раскодирования литералов инструментами. */
static const char ENT_AMP[] = { '&', 'a', 'm', 'p', ';', '\0' };
static const char ENT_LT[] = { '&', 'l', 't', ';', '\0' };
static const char ENT_GT[] = { '&', 'g', 't', ';', '\0' };
static const char ENT_QUOT[] = { '&', 'q', 'u', 'o', 't', ';', '\0' };
static const char ENT_APOS[] = { '&', '#', '3', '9', ';', '\0' };
static const char ENT_SLASH[] = { '&', '#', '4', '7', ';', '\0' };

static void test_escape(void)
{
    char out[128];
    const char *raw = "<script>alert(\"x\") & 'y' / z</script>";
    const size_t len = tg_html_escape(raw, strlen(raw), out, sizeof(out));
    CHECK(len == strlen(out));
    CHECK(strstr(out, ENT_LT) != NULL);
    CHECK(strstr(out, ENT_GT) != NULL);
    CHECK(strstr(out, ENT_AMP) != NULL);
    CHECK(strstr(out, ENT_QUOT) != NULL);
    CHECK(strstr(out, ENT_APOS) != NULL);
    CHECK(strstr(out, ENT_SLASH) != NULL);
    CHECK(strchr(out, '<') == NULL);
    CHECK(strchr(out, '>') == NULL);

    /* Маленький буфер не переполняется и завершается нулём. */
    char tiny[8];
    (void)tg_html_escape("<<<<", 4, tiny, sizeof(tiny));
    CHECK(strlen(tiny) < sizeof(tiny));

    char empty[4];
    CHECK(tg_html_escape("", 0, empty, sizeof(empty)) == 0);
    CHECK(empty[0] == '\0');
}

static void test_substitution(void)
{
    static const entry_t entries[] = {
        { "title", "Instances", true },
        { "count", "3", true },
        { "empty", "", false },
        { "html", "<b>raw</b>", true },
        { "evil", "<img src=x onerror=alert(1)>", true },
    };
    lookup_ctx_t ctx = { entries, TG_ARRAY_LEN(entries) };

    const char *tpl = "<h1>{{title}}</h1><p>{{count}} / {{empty}}</p><div>{{{html}}}</div>"
                      "<div>{{evil}}</div>";
    char *out = NULL;
    size_t out_len = 0;
    CHECK(tg_tpl_render(tpl, strlen(tpl), lookup, &ctx, &out, &out_len) == TG_OK);
    CHECK(out != NULL);
    if (out != NULL) {
        CHECK(strstr(out, "<h1>Instances</h1>") != NULL);
        CHECK(strstr(out, "<p>3 / </p>") != NULL);
        CHECK(strstr(out, "<div><b>raw</b></div>") != NULL);
        CHECK(strstr(out, "<img") == NULL);
        CHECK(strstr(out, "onerror=alert(1)") != NULL);
        CHECK(out_len == strlen(out));
        free(out);
    }

    /* Неизвестный ключ не ломает рендер. */
    out = NULL;
    CHECK(tg_tpl_render("[{{missing}}]", sizeof("[{{missing}}]") - 1, lookup, &ctx, &out,
                        &out_len) == TG_OK);
    CHECK(out != NULL && strcmp(out, "[]") == 0);
    free(out);
}

static void test_conditionals(void)
{
    static const entry_t entries[] = {
        { "ok", "yes", true },
        { "no", "", false },
        { "deep", "1", true },
    };
    lookup_ctx_t ctx = { entries, TG_ARRAY_LEN(entries) };

    const char *tpl = "A{{#if ok}}B{{/if}}C{{#if no}}D{{/if}}E";
    char *out = NULL;
    size_t out_len = 0;
    CHECK(tg_tpl_render(tpl, strlen(tpl), lookup, &ctx, &out, &out_len) == TG_OK);
    CHECK(out != NULL && strcmp(out, "ABCE") == 0);
    free(out);

    /* Вложенность. */
    const char *nested = "{{#if ok}}1{{#if deep}}2{{/if}}3{{/if}}";
    out = NULL;
    CHECK(tg_tpl_render(nested, strlen(nested), lookup, &ctx, &out, &out_len) == TG_OK);
    CHECK(out != NULL && strcmp(out, "123") == 0);
    free(out);

    /* Ложное внешнее условие скрывает вложенный блок целиком. */
    const char *hidden = "{{#if no}}x{{#if ok}}y{{/if}}z{{/if}}!";
    out = NULL;
    CHECK(tg_tpl_render(hidden, strlen(hidden), lookup, &ctx, &out, &out_len) == TG_OK);
    CHECK(out != NULL && strcmp(out, "!") == 0);
    free(out);
}

static void test_errors(void)
{
    static const entry_t entries[] = { { "ok", "1", true } };
    lookup_ctx_t ctx = { entries, TG_ARRAY_LEN(entries) };
    char *out = NULL;
    size_t out_len = 0;

    CHECK(tg_tpl_render("{{#if ok}}no end", 16, lookup, &ctx, &out, &out_len) == TG_ERR_FORMAT);
    CHECK(out == NULL);

    CHECK(tg_tpl_render("{{unclosed", 10, lookup, &ctx, &out, &out_len) == TG_ERR_FORMAT);
    CHECK(tg_tpl_render("{{{unclosed", 11, lookup, &ctx, &out, &out_len) == TG_ERR_FORMAT);
    CHECK(tg_tpl_render("{{#if }}x{{/if}}", 17, lookup, &ctx, &out, &out_len) == TG_ERR_FORMAT);

    /* Слишком глубокая вложенность. */
    char deep[512];
    size_t off = 0;
    for (int i = 0; i < 12; i++) {
        off += (size_t)snprintf(deep + off, sizeof(deep) - off, "{{#if ok}}");
    }
    for (int i = 0; i < 12; i++) {
        off += (size_t)snprintf(deep + off, sizeof(deep) - off, "{{/if}}");
    }
    CHECK(tg_tpl_render(deep, off, lookup, &ctx, &out, &out_len) == TG_ERR_TOOBIG);

    CHECK(tg_tpl_render(NULL, 0, lookup, &ctx, &out, &out_len) == TG_ERR_INVAL);
}

int main(void)
{
    tg_log_set_level(TG_LOG_LEVEL_ERROR);

    test_escape();
    test_substitution();
    test_conditionals();
    test_errors();

    if (g_failures != 0) {
        (void)fprintf(stderr, "%d failure(s)\n", g_failures);
        return EXIT_FAILURE;
    }
    (void)printf("all template tests passed\n");
    return EXIT_SUCCESS;
}

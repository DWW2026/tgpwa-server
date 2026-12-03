/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdio.h>
#include <string.h>

#include "tgpwa/json.h"

static int g_failures;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            g_failures++;                                                                          \
        }                                                                                          \
    } while (0)

#define PARSE_OK(doc, text, root)                                                                  \
    (tg_json_parse(&(doc), (text), sizeof(text) - 1u, &(root)) == TG_OK)

#define PARSE_FAIL(doc, text, root, err)                                                           \
    (tg_json_parse(&(doc), (text), sizeof(text) - 1u, &(root)) == (err))

static void test_basic(void)
{
    tg_json_doc_t doc;
    tg_json_value_t *root = NULL;
    const char text[] = "{\"a\":1,\"b\":\"x\",\"c\":true,\"d\":null,\"e\":[1,2],\"f\":-3.5e2}";
    CHECK(PARSE_OK(doc, text, root));
    CHECK(root != NULL && root->type == TG_JSON_OBJECT);

    uint64_t u = 0;
    CHECK(tg_json_u64(tg_json_get(root, "a"), &u) && u == 1u);
    CHECK(!tg_json_u64(tg_json_get(root, "f"), &u));

    tg_str_t s = { 0 };
    CHECK(tg_json_string(tg_json_get(root, "b"), &s) && s.len == 1u && s.data[0] == 'x');

    bool b = false;
    CHECK(tg_json_bool_value(tg_json_get(root, "c"), &b) && b);
    CHECK(!tg_json_bool_value(tg_json_get(root, "a"), &b));

    CHECK(tg_json_is_null(tg_json_get(root, "d")));
    CHECK(!tg_json_is_null(tg_json_get(root, "a")));

    const tg_json_value_t *arr = tg_json_get(root, "e");
    CHECK(arr != NULL && arr->type == TG_JSON_ARRAY);
    CHECK(arr->child != NULL && arr->child->next != NULL && arr->child->next->next == NULL);
    CHECK(tg_json_u64(arr->child->next, &u) && u == 2u);

    CHECK(tg_json_get(root, "missing") == NULL);
    CHECK(tg_json_get(NULL, "a") == NULL);
    CHECK(tg_json_get(root, NULL) == NULL);
}

static void test_nested(void)
{
    tg_json_doc_t doc;
    tg_json_value_t *root = NULL;
    const char text[] = "{\"outer\":{\"inner\":[{\"k\":\"v\"}]}}";
    CHECK(PARSE_OK(doc, text, root));

    const tg_json_value_t *outer = tg_json_get(root, "outer");
    const tg_json_value_t *inner = tg_json_get(outer, "inner");
    CHECK(inner != NULL && inner->type == TG_JSON_ARRAY);
    const tg_json_value_t *item = inner->child;
    CHECK(item != NULL && item->type == TG_JSON_OBJECT);
    tg_str_t v = { 0 };
    CHECK(tg_json_string(tg_json_get(item, "k"), &v) && tg_str_eq_cstr(v, "v"));
}

static void test_decode(void)
{
    tg_json_doc_t doc;
    tg_json_value_t *root = NULL;
    const char text[] = "\"a\\nb\\u0041\\u00e9\\ud83d\\ude00\\t\\\"\\\\\\/\"";
    CHECK(PARSE_OK(doc, text, root));
    CHECK(root->type == TG_JSON_STRING);

    char out[64];
    size_t out_len = 0;
    CHECK(tg_json_decode_string(root->raw, out, sizeof(out), &out_len) == TG_OK);
    const char expected[] = "a\nbA\xc3\xa9\xf0\x9f\x98\x80\t\"\\/";
    CHECK(out_len == sizeof(expected) - 1u);
    CHECK(memcmp(out, expected, sizeof(expected) - 1u) == 0);
    CHECK(out[out_len] == '\0');

    /* Малый буфер — TOOBIG, без записи за границу. */
    char tiny[4];
    CHECK(tg_json_decode_string(root->raw, tiny, sizeof(tiny), &out_len) == TG_ERR_TOOBIG);
}

static void test_escape_roundtrip(void)
{
    /* "e" вынесен из \x-escape: иначе '\x01e' разбирается как один байт 0x1E. */
    const char input[] = "a\"b\\c\nd\x01"
                         "e";
    char escaped[128];
    CHECK(tg_json_escape(input, sizeof(input) - 1u, escaped, sizeof(escaped)) == TG_OK);
    CHECK(escaped[0] == '"');
    CHECK(strstr(escaped, "\\\"") != NULL);
    CHECK(strstr(escaped, "\\\\") != NULL);
    CHECK(strstr(escaped, "\\n") != NULL);
    CHECK(strstr(escaped, "\\u0001") != NULL);

    tg_json_doc_t doc;
    tg_json_value_t *root = NULL;
    const size_t escaped_len = strlen(escaped);
    CHECK(tg_json_parse(&doc, escaped, escaped_len, &root) == TG_OK);

    char decoded[128];
    size_t decoded_len = 0;
    CHECK(tg_json_decode_string(root->raw, decoded, sizeof(decoded), &decoded_len) == TG_OK);
    CHECK(decoded_len == sizeof(input) - 1u);
    CHECK(memcmp(decoded, input, decoded_len) == 0);

    /* Буфер меньше требуемого — ошибка, а не переполнение. */
    char small[3];
    CHECK(tg_json_escape(input, sizeof(input) - 1u, small, sizeof(small)) == TG_ERR_TOOBIG);
}

static void test_rejects(void)
{
    tg_json_doc_t doc;
    tg_json_value_t *root = NULL;

    CHECK(PARSE_FAIL(doc, "{\"a\":1,}", root, TG_ERR_FORMAT));
    CHECK(PARSE_FAIL(doc, "{\"a\":01}", root, TG_ERR_FORMAT));
    CHECK(PARSE_FAIL(doc, "{\"a\":+1}", root, TG_ERR_FORMAT));
    CHECK(PARSE_FAIL(doc, "{\"a\":.5}", root, TG_ERR_FORMAT));
    CHECK(PARSE_FAIL(doc, "{\"a\":1e}", root, TG_ERR_FORMAT));
    CHECK(PARSE_FAIL(doc, "{\"a\":1} x", root, TG_ERR_FORMAT));
    CHECK(PARSE_FAIL(doc, "{\"a\":1,\"a\":2}", root, TG_ERR_FORMAT));
    CHECK(PARSE_FAIL(doc, "{\"a\":1 \"b\":2}", root, TG_ERR_FORMAT));
    CHECK(PARSE_FAIL(doc, "[1,]", root, TG_ERR_FORMAT));
    CHECK(PARSE_FAIL(doc, "{", root, TG_ERR_FORMAT));
    CHECK(PARSE_FAIL(doc, "nan", root, TG_ERR_FORMAT));
    CHECK(PARSE_FAIL(doc, "", root, TG_ERR_FORMAT));
    CHECK(PARSE_FAIL(doc, "\"\\x\"", root, TG_ERR_FORMAT));
    CHECK(PARSE_FAIL(doc, "\"\\ud800\"", root, TG_ERR_FORMAT));
    CHECK(PARSE_FAIL(doc, "\"\\udc00\"", root, TG_ERR_FORMAT));
    CHECK(PARSE_FAIL(doc, "\"\\ud800\\u0041\"", root, TG_ERR_FORMAT));
    CHECK(PARSE_FAIL(doc, "\"a\x01\"", root, TG_ERR_FORMAT));
    CHECK(PARSE_FAIL(doc, "tru", root, TG_ERR_FORMAT));
    CHECK(PARSE_FAIL(doc, "nul", root, TG_ERR_FORMAT));

    /* Управляющий символ вне строки тоже недопустим. */
    CHECK(PARSE_FAIL(doc, "{\"a\":1}\x01", root, TG_ERR_FORMAT));
}

static void test_limits(void)
{
    tg_json_doc_t doc;
    tg_json_value_t *root = NULL;

    char deep[81];
    for (size_t i = 0; i < 40u; i++) {
        deep[i] = '[';
        deep[40u + i] = ']';
    }
    deep[80] = '\0';
    CHECK(tg_json_parse(&doc, deep, 80, &root) == TG_ERR_TOOBIG);

    char wide[1024];
    size_t pos = 0;
    wide[pos++] = '[';
    for (size_t i = 0; i < 300u; i++) {
        if (i != 0) {
            wide[pos++] = ',';
        }
        wide[pos++] = '1';
    }
    wide[pos++] = ']';
    CHECK(tg_json_parse(&doc, wide, pos, &root) == TG_ERR_TOOBIG);
}

static void test_u64(void)
{
    tg_json_doc_t doc;
    tg_json_value_t *root = NULL;
    const char text[] = "[18446744073709551615,18446744073709551616,-1,1.5,1e3]";
    CHECK(PARSE_OK(doc, text, root));

    uint64_t u = 0;
    const tg_json_value_t *v = root->child;
    CHECK(tg_json_u64(v, &u) && u == 18446744073709551615ULL);
    CHECK(!tg_json_u64(v->next, &u));
    CHECK(!tg_json_u64(v->next->next, &u));
    CHECK(!tg_json_u64(v->next->next->next, &u));
    CHECK(!tg_json_u64(v->next->next->next->next, &u));
}

int main(void)
{
    test_basic();
    test_nested();
    test_decode();
    test_escape_roundtrip();
    test_rejects();
    test_limits();
    test_u64();

    if (g_failures != 0) {
        (void)fprintf(stderr, "test_json: %d проверок провалено\n", g_failures);
        return 1;
    }
    (void)printf("test_json: ok\n");
    return 0;
}

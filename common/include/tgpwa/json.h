/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_JSON_H
#define TGPWA_JSON_H

#include "tgpwa/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Строгий JSON-парсер без аллокаций.
 *
 * Документ разбирается в фиксированный массив узлов tg_json_doc_t; строки
 * (tg_str_t) указывают внутрь исходного буфера, поэтому буфер должен жить,
 * пока используется дерево. Поддерживается ровно RFC 8259:
 *   - никаких комментариев, trailing comma, NaN/Infinity, ведущих нулей;
 *   - управляющие символы внутри строк запрещены;
 *   - \uXXXX валидируются, суррогатные пары должны быть парными;
 *   - дубликаты ключей в объекте — ошибка (защита от подмены полей). */

#define TG_JSON_MAX_NODES 256u
#define TG_JSON_MAX_DEPTH TG_MAX_JSON_DEPTH

typedef enum {
    TG_JSON_NULL = 0,
    TG_JSON_BOOL,
    TG_JSON_NUMBER,
    TG_JSON_STRING,
    TG_JSON_ARRAY,
    TG_JSON_OBJECT
} tg_json_type_t;

typedef struct tg_json_value tg_json_value_t;

struct tg_json_value {
    tg_json_type_t type;
    bool boolean;
    tg_str_t raw;   /* NUMBER: лексема целиком; STRING: содержимое без кавычек */
    tg_str_t key;   /* имя члена объекта без кавычек, иначе пусто */
    tg_json_value_t *child; /* первый элемент массива / первый член объекта */
    tg_json_value_t *next;  /* следующий сосед */
};

typedef struct {
    tg_json_value_t nodes[TG_JSON_MAX_NODES];
    size_t count;
} tg_json_doc_t;

/* Разбирает ровно один JSON-документ. root заполняется при TG_OK. */
tg_status_t tg_json_parse(tg_json_doc_t *doc, const char *buf, size_t len, tg_json_value_t **root);

/* Поиск члена объекта по имени. NULL, если значение не объект или ключа нет. */
const tg_json_value_t *tg_json_get(const tg_json_value_t *obj, const char *key);

bool tg_json_is_null(const tg_json_value_t *v);
bool tg_json_bool_value(const tg_json_value_t *v, bool *out);

/* Строка без декодирования escape-последовательностей. */
bool tg_json_string(const tg_json_value_t *v, tg_str_t *out);

/* Десятичное целое без знака. false при не-числе, знаке, дроби или переполнении. */
bool tg_json_u64(const tg_json_value_t *v, uint64_t *out);

/* Декодирует строку (включая \uXXXX и суррогатные пары) в out.
 * out всегда завершается нулём при успехе. */
tg_status_t tg_json_decode_string(tg_str_t raw, char *out, size_t out_size, size_t *out_len);

/* Сериализует строку как JSON-литерал вместе с кавычками. */
tg_status_t tg_json_escape(const char *in, size_t len, char *out, size_t out_size);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_JSON_H */

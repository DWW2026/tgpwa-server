/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_TEMPLATE_H
#define TGPWA_TEMPLATE_H

#include "tgpwa/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Минимальный SSR-шаблонизатор для админки.
 *
 * Синтаксис:
 *   {{key}}          — значение с HTML-экранированием
 *   {{{key}}}        — значение без экранирования (только для доверенного HTML)
 *   {{#if key}}...{{/if}} — блок, если значение истинно
 *
 * Неизвестный ключ даёт пустую строку и ложное условие: шаблон не падает
 * из-за отсутствующих данных. Вложенность #if — до 8 уровней.
 * Логики в шаблонах нет: циклы и вычисления собираются в C. */

#define TG_TPL_MAX_DEPTH 8u

typedef bool (*tg_tpl_lookup_fn)(void *ctx, const char *key, size_t key_len, tg_str_t *value,
                                 bool *truthy);

/* Экранирует & < > " ' / для вставки в HTML-текст и атрибуты.
 * Возвращает длину результата (без NUL) или TG_ERR_TOOBIG-подобный 0 при нехватке места. */
size_t tg_html_escape(const char *in, size_t len, char *out, size_t out_size);

/* Рендерит шаблон. Результат выделяется malloc и завершается NUL:
 * освобождать free(). */
tg_status_t tg_tpl_render(const char *tpl, size_t tpl_len, tg_tpl_lookup_fn lookup, void *ctx,
                          char **out, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_TEMPLATE_H */

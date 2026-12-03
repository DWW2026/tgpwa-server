/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_MEDIA_H
#define TGPWA_MEDIA_H

#include "tgpwa/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Реестр медиафайлов TDLib и разбор HTTP Range.
 *
 * TDLib складывает скачанные файлы в files_directory и сообщает путь в
 * updateFile / объекте file. Реестр хранит соответствие file_id → локальный
 * путь, чтобы HTTP-слой мог отдать файл через sendfile(), не обращаясь к
 * TDLib в момент запроса. Реестр обновляется в том же epoll-потоке, что и
 * HTTP-запросы, поэтому блокировки не нужны.
 *
 * Безопасность: путь принимается только если после realpath() он лежит под
 * заданным корнем files_directory. MIME определяется по сигнатуре файла, а не
 * по расширению или данным клиента. */

#define TG_MEDIA_MAX_ENTRIES 512u
#define TG_MEDIA_PATH_MAX 1024u
#define TG_MEDIA_MIME_MAX 64u

typedef struct tg_media tg_media_t;

tg_media_t *tg_media_create(void);
void tg_media_destroy(tg_media_t *media);

/* Корень files_directory. NULL или пустая строка запрещает выдачу файлов:
 * каждый путь должен подтверждаться realpath-проверкой под этим корнем. */
void tg_media_set_root(tg_media_t *media, const char *files_root);

/* Разбирает updateFile или объект file и обновляет реестр.
 * Возвращает true, если сообщение относилось к файлу и было обработано. */
bool tg_media_apply_update(tg_media_t *media, const char *json, size_t len);

/* Ищет готовый файл. При успехе копирует путь и возвращает размер из stat().
 * false — файла нет, он ещё качается или путь не прошёл проверку. */
bool tg_media_lookup(tg_media_t *media, uint64_t file_id, char *path, size_t path_size,
                     uint64_t *size);

/* MIME по сигнатуре файла. Возвращает NULL, если файл не читается. */
const char *tg_media_sniff_mime(const char *path);

/* true — MIME разрешён для inline-отдачи через /media. */
bool tg_media_mime_is_inline(const char *mime);

/* Расширение для Content-Disposition; пустая строка, если неизвестно. */
const char *tg_media_mime_extension(const char *mime);

typedef enum {
    TG_MEDIA_RANGE_NONE = 0, /* заголовка Range нет — отдаётся весь файл */
    TG_MEDIA_RANGE_OK,       /* start/end заполнены, end включительный */
    TG_MEDIA_RANGE_INVALID   /* 416 */
} tg_media_range_result_t;

/* Разбирает "bytes=start-end", "bytes=start-" или "bytes=-suffix".
 * Несколько диапазонов и мусор считаются INVALID (multipart не поддерживаем). */
tg_media_range_result_t tg_media_parse_range(const char *value, uint64_t total, uint64_t *start,
                                             uint64_t *end);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_MEDIA_H */

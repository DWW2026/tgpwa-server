/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_VFS_H
#define TGPWA_VFS_H

#include "tgpwa/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Бандл PWA в оперативной памяти.
 *
 * Модель владения:
 *   tg_vfs_create()   -> refs = 1 (владелец — вызывающий);
 *   tg_vfs_acquire()  -> refs++ на время HTTP-ответа;
 *   tg_vfs_release()  -> refs--; при 0 память освобождается (munlock + free).
 *
 * Горячее обновление: новый VFS собирается рядом, указатель на него
 * публикуется через atomic_store, старый освобождается после последнего ответа. */

typedef struct {
    char *path;   /* абсолютный, нормализованный */
    uint8_t *data;
    size_t size;
    char mime[64];
    bool immutable; /* можно отдавать с Cache-Control: immutable */
    bool locked;    /* mlock применён */
} tg_vfs_file_t;

typedef struct tg_vfs tg_vfs_t;

tg_vfs_t *tg_vfs_create(const char *version);

/* Копирует данные. Путь обязан проходить tg_path_is_safe(), дубликаты отклоняются. */
tg_status_t tg_vfs_add_file(tg_vfs_t *vfs, const char *path, const void *data, size_t size,
                            const char *mime, bool immutable);

/* То же, но забирает владение буфером (malloc'ed). При ошибке буфер освобождается. */
tg_status_t tg_vfs_add_file_owned(tg_vfs_t *vfs, const char *path, uint8_t *data, size_t size,
                                  const char *mime, bool immutable);

const tg_vfs_file_t *tg_vfs_find(const tg_vfs_t *vfs, tg_str_t path);
const char *tg_vfs_version(const tg_vfs_t *vfs);
size_t tg_vfs_file_count(const tg_vfs_t *vfs);
size_t tg_vfs_bytes(const tg_vfs_t *vfs);

/* mlock всех файлов. При неудаче возвращает TG_ERR_IO: сервер обязан
 * отказаться от бандла (fail-closed), а не держать ассеты в swap. */
tg_status_t tg_vfs_lock(tg_vfs_t *vfs);

void tg_vfs_acquire(tg_vfs_t *vfs);
void tg_vfs_release(tg_vfs_t *vfs);

/* Whitelist MIME для Content-Disposition: inline (медиа в плеере). */
bool tg_mime_is_inline_safe(tg_str_t mime);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_VFS_H */

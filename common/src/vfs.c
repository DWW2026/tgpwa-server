/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/vfs.h"

#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#include "tgpwa/log.h"
#include "tgpwa/secure.h"
#include "tgpwa/util.h"

#define TG_VFS_MAX_FILES 512u
#define TG_VFS_MAX_PATH 512u

struct tg_vfs {
    char version[32];
    tg_vfs_file_t *files;
    size_t count;
    size_t capacity;
    size_t bytes;
    atomic_uint refs;
};

tg_vfs_t *tg_vfs_create(const char *version)
{
    tg_vfs_t *vfs = calloc(1, sizeof(*vfs));
    if (vfs == NULL) {
        return NULL;
    }
    (void)tg_strlcpy(vfs->version, (version != NULL) ? version : "0", sizeof(vfs->version));
    atomic_init(&vfs->refs, 1u);
    return vfs;
}

static void file_destroy(tg_vfs_file_t *file)
{
    if (file->data != NULL) {
        if (file->locked) {
            (void)tg_munlock_region(file->data, file->size);
        }
        tg_secure_zero(file->data, file->size);
        free(file->data);
    }
    free(file->path);
    file->data = NULL;
    file->path = NULL;
    file->size = 0;
    file->locked = false;
}

static void vfs_destroy(tg_vfs_t *vfs)
{
    for (size_t i = 0; i < vfs->count; i++) {
        file_destroy(&vfs->files[i]);
    }
    free(vfs->files);
    free(vfs);
}

tg_status_t tg_vfs_add_file_owned(tg_vfs_t *vfs, const char *path, uint8_t *data, size_t size,
                                  const char *mime, bool immutable)
{
    if (vfs == NULL || path == NULL || (data == NULL && size != 0)) {
        free(data);
        return TG_ERR_INVAL;
    }

    const tg_str_t path_str = tg_str(path);
    if (!tg_path_is_safe(path_str) || path_str.len > TG_VFS_MAX_PATH) {
        free(data);
        return TG_ERR_INVAL;
    }

    if (vfs->count >= TG_VFS_MAX_FILES) {
        free(data);
        return TG_ERR_TOOBIG;
    }
    for (size_t i = 0; i < vfs->count; i++) {
        if (strcmp(vfs->files[i].path, path) == 0) {
            free(data);
            return TG_ERR_INVAL; /* дубликат пути */
        }
    }

    if (vfs->count == vfs->capacity) {
        const size_t next = (vfs->capacity == 0) ? 32u : vfs->capacity * 2u;
        if (next > TG_VFS_MAX_FILES) {
            free(data);
            return TG_ERR_TOOBIG;
        }
        tg_vfs_file_t *grown = realloc(vfs->files, next * sizeof(*grown));
        if (grown == NULL) {
            free(data);
            return TG_ERR_NOMEM;
        }
        vfs->files = grown;
        vfs->capacity = next;
    }

    char *path_copy = strdup(path);
    if (path_copy == NULL) {
        free(data);
        return TG_ERR_NOMEM;
    }

    tg_vfs_file_t *file = &vfs->files[vfs->count];
    memset(file, 0, sizeof(*file));
    file->path = path_copy;
    file->data = data;
    file->size = size;
    file->immutable = immutable;
    file->locked = false;
    (void)tg_strlcpy(file->mime, (mime != NULL) ? mime : "application/octet-stream",
                     sizeof(file->mime));

    vfs->count++;
    vfs->bytes += size;
    return TG_OK;
}

tg_status_t tg_vfs_add_file(tg_vfs_t *vfs, const char *path, const void *data, size_t size,
                            const char *mime, bool immutable)
{
    if (vfs == NULL || path == NULL || (data == NULL && size != 0)) {
        return TG_ERR_INVAL;
    }

    uint8_t *copy = NULL;
    if (size > 0) {
        copy = malloc(size);
        if (copy == NULL) {
            return TG_ERR_NOMEM;
        }
        memcpy(copy, data, size);
    }
    return tg_vfs_add_file_owned(vfs, path, copy, size, mime, immutable);
}

const tg_vfs_file_t *tg_vfs_find(const tg_vfs_t *vfs, tg_str_t path)
{
    if (vfs == NULL || path.data == NULL) {
        return NULL;
    }
    for (size_t i = 0; i < vfs->count; i++) {
        const char *candidate = vfs->files[i].path;
        const size_t len = strlen(candidate);
        if (len == path.len && memcmp(candidate, path.data, len) == 0) {
            return &vfs->files[i];
        }
    }
    return NULL;
}

const char *tg_vfs_version(const tg_vfs_t *vfs)
{
    return (vfs != NULL) ? vfs->version : "";
}

size_t tg_vfs_file_count(const tg_vfs_t *vfs)
{
    return (vfs != NULL) ? vfs->count : 0;
}

size_t tg_vfs_bytes(const tg_vfs_t *vfs)
{
    return (vfs != NULL) ? vfs->bytes : 0;
}

tg_status_t tg_vfs_lock(tg_vfs_t *vfs)
{
    if (vfs == NULL) {
        return TG_ERR_INVAL;
    }
    for (size_t i = 0; i < vfs->count; i++) {
        tg_vfs_file_t *file = &vfs->files[i];
        if (file->size == 0 || file->locked) {
            continue;
        }
        if (tg_mlock_region(file->data, file->size) != TG_OK) {
            TG_LOG_ERROR("не удалось mlock %s (%zu байт): бандл отвергнут", file->path, file->size);
            return TG_ERR_IO;
        }
        file->locked = true;
    }
    return TG_OK;
}

void tg_vfs_acquire(tg_vfs_t *vfs)
{
    if (vfs == NULL) {
        return;
    }
    (void)atomic_fetch_add_explicit(&vfs->refs, 1u, memory_order_relaxed);
}

void tg_vfs_release(tg_vfs_t *vfs)
{
    if (vfs == NULL) {
        return;
    }
    const unsigned prev = atomic_fetch_sub_explicit(&vfs->refs, 1u, memory_order_acq_rel);
    if (prev == 1u) {
        vfs_destroy(vfs);
    }
}

bool tg_mime_is_inline_safe(tg_str_t mime)
{
    static const char *const whitelist[] = {
        "video/mp4",  "video/webm", "audio/ogg",  "audio/mpeg", "audio/mp4",
        "image/jpeg", "image/png",  "image/webp", "image/gif",
    };
    for (size_t i = 0; i < TG_ARRAY_LEN(whitelist); i++) {
        const char *allowed = whitelist[i];
        const size_t len = strlen(allowed);
        if (mime.len != len) {
            continue;
        }
        bool equal = true;
        for (size_t k = 0; k < len; k++) {
            const unsigned char c = mime.data[k];
            const unsigned char lowered =
                (c >= 'A' && c <= 'Z') ? (unsigned char)(c - 'A' + 'a') : c;
            if (lowered != (unsigned char)allowed[k]) {
                equal = false;
                break;
            }
        }
        if (equal) {
            return true;
        }
    }
    return false;
}

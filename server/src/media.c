/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/media.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#include "tgpwa/json.h"
#include "tgpwa/log.h"
#include "tgpwa/util.h"
#include "tgpwa/vfs.h"

#define TG_MEDIA_REALPATH_MAX 4096u
#define TG_MEDIA_SNIFF_BYTES 64u

typedef struct {
    uint64_t file_id;
    char path[TG_MEDIA_PATH_MAX];
    uint64_t size;
    bool ready;
    bool used;
    uint64_t updated_ms;
} media_entry_t;

struct tg_media {
    media_entry_t entries[TG_MEDIA_MAX_ENTRIES];
    char root[TG_MEDIA_PATH_MAX];
    bool have_root;
};

tg_media_t *tg_media_create(void)
{
    return calloc(1, sizeof(tg_media_t));
}

void tg_media_destroy(tg_media_t *media)
{
    free(media);
}

void tg_media_set_root(tg_media_t *media, const char *files_root)
{
    if (media == NULL) {
        return;
    }
    media->root[0] = '\0';
    media->have_root = false;
    if (files_root == NULL || files_root[0] == '\0') {
        return;
    }
    if (tg_strlcpy(media->root, files_root, sizeof(media->root)) >= sizeof(media->root)) {
        media->root[0] = '\0';
        return;
    }
    media->have_root = true;
}

/* Путь принимается только если realpath() лежит под корнем files_directory. */
static bool path_under_root(const tg_media_t *media, const char *path)
{
    if (media == NULL || !media->have_root || path == NULL || path[0] != '/') {
        return false;
    }
    char resolved[TG_MEDIA_REALPATH_MAX];
    char root[TG_MEDIA_REALPATH_MAX];
    if (realpath(path, resolved) == NULL || realpath(media->root, root) == NULL) {
        return false;
    }
    const size_t root_len = strlen(root);
    if (root_len == 0 || strncmp(resolved, root, root_len) != 0) {
        return false;
    }
    return resolved[root_len] == '\0' || resolved[root_len] == '/';
}

static media_entry_t *entry_for_update(tg_media_t *media, uint64_t file_id, uint64_t now)
{
    media_entry_t *free_slot = NULL;
    media_entry_t *oldest = NULL;
    for (size_t i = 0; i < TG_MEDIA_MAX_ENTRIES; i++) {
        media_entry_t *e = &media->entries[i];
        if (e->used && e->file_id == file_id) {
            e->updated_ms = now;
            return e;
        }
        if (!e->used) {
            if (free_slot == NULL) {
                free_slot = e;
            }
        } else if (oldest == NULL || e->updated_ms < oldest->updated_ms) {
            oldest = e;
        }
    }
    media_entry_t *slot = (free_slot != NULL) ? free_slot : oldest;
    if (slot == NULL) {
        return NULL;
    }
    memset(slot, 0, sizeof(*slot));
    slot->used = true;
    slot->file_id = file_id;
    slot->updated_ms = now;
    return slot;
}

/* Разбирает объект file. Возвращает true, если это действительно file. */
static bool apply_file_object(tg_media_t *media, const tg_json_value_t *file)
{
    const tg_json_value_t *type = tg_json_get(file, "@type");
    tg_str_t type_name;
    if (type != NULL && tg_json_string(type, &type_name) &&
        !tg_str_eq_cstr(type_name, "file")) {
        return false;
    }

    uint64_t file_id = 0;
    if (!tg_json_u64(tg_json_get(file, "id"), &file_id)) {
        return false;
    }
    uint64_t size = 0;
    (void)tg_json_u64(tg_json_get(file, "size"), &size);

    const tg_json_value_t *local = tg_json_get(file, "local");
    bool completed = false;
    char path[TG_MEDIA_PATH_MAX];
    path[0] = '\0';
    if (local != NULL) {
        (void)tg_json_bool_value(tg_json_get(local, "is_downloading_completed"), &completed);
        tg_str_t raw;
        if (tg_json_string(tg_json_get(local, "path"), &raw)) {
            (void)tg_json_decode_string(raw, path, sizeof(path), NULL);
        }
    }

    media_entry_t *entry = entry_for_update(media, file_id, tg_now_mono_ms());
    if (entry == NULL) {
        return true;
    }
    entry->size = size;
    entry->path[0] = '\0';
    entry->ready = false;
    if (completed && path[0] != '\0' && path_under_root(media, path)) {
        (void)tg_strlcpy(entry->path, path, sizeof(entry->path));
        entry->ready = true;
    } else if (completed && path[0] != '\0') {
        TG_LOG_WARN("media: путь file_id=%llu вне files_directory, отклонён",
                    (unsigned long long)file_id);
    }
    return true;
}

bool tg_media_apply_update(tg_media_t *media, const char *json, size_t len)
{
    if (media == NULL || json == NULL || len == 0) {
        return false;
    }
    /* Дешёвый фильтр: не разбираем каждое сообщение TDLib (лимит 256 узлов). */
    if (memmem(json, len, "\"@type\":\"updateFile\"", 20u) == NULL &&
        memmem(json, len, "\"@type\":\"file\"", 14u) == NULL) {
        return false;
    }

    tg_json_doc_t doc;
    tg_json_value_t *root = NULL;
    if (tg_json_parse(&doc, json, len, &root) != TG_OK || root == NULL) {
        return false;
    }
    tg_str_t type;
    if (!tg_json_string(tg_json_get(root, "@type"), &type)) {
        return false;
    }
    if (tg_str_eq_cstr(type, "updateFile")) {
        const tg_json_value_t *file = tg_json_get(root, "file");
        return file != NULL && apply_file_object(media, file);
    }
    if (tg_str_eq_cstr(type, "file")) {
        return apply_file_object(media, root);
    }
    return false;
}

bool tg_media_lookup(tg_media_t *media, uint64_t file_id, char *path, size_t path_size,
                     uint64_t *size)
{
    if (media == NULL || path == NULL || path_size == 0) {
        return false;
    }
    for (size_t i = 0; i < TG_MEDIA_MAX_ENTRIES; i++) {
        media_entry_t *e = &media->entries[i];
        if (!e->used || e->file_id != file_id || !e->ready) {
            continue;
        }
        struct stat st;
        if (stat(e->path, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
            return false;
        }
        if (!path_under_root(media, e->path)) {
            return false;
        }
        if (tg_strlcpy(path, e->path, path_size) >= path_size) {
            return false;
        }
        if (size != NULL) {
            *size = (uint64_t)st.st_size;
        }
        return true;
    }
    return false;
}

static bool read_head(const char *path, uint8_t *buf, size_t *out_len)
{
    const int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        return false;
    }
    ssize_t n;
    do {
        n = read(fd, buf, TG_MEDIA_SNIFF_BYTES);
    } while (n < 0 && errno == EINTR);
    (void)close(fd);
    if (n < 0) {
        return false;
    }
    *out_len = (size_t)n;
    return true;
}

const char *tg_media_sniff_mime(const char *path)
{
    if (path == NULL) {
        return NULL;
    }
    uint8_t b[TG_MEDIA_SNIFF_BYTES];
    size_t n = 0;
    if (!read_head(path, b, &n) || n < 12u) {
        return NULL;
    }

    if (n >= 8u && memcmp(b, "\x89PNG\r\n\x1a\n", 8u) == 0) {
        return "image/png";
    }
    if (n >= 3u && b[0] == 0xFFu && b[1] == 0xD8u && b[2] == 0xFFu) {
        return "image/jpeg";
    }
    if (n >= 6u && (memcmp(b, "GIF87a", 6u) == 0 || memcmp(b, "GIF89a", 6u) == 0)) {
        return "image/gif";
    }
    if (n >= 12u && memcmp(b, "RIFF", 4u) == 0 && memcmp(b + 8u, "WEBP", 4u) == 0) {
        return "image/webp";
    }
    if (n >= 4u && memcmp(b, "OggS", 4u) == 0) {
        return "audio/ogg";
    }
    if (n >= 4u && memcmp(b, "fLaC", 4u) == 0) {
        return "audio/flac";
    }
    if (n >= 3u && memcmp(b, "ID3", 3u) == 0) {
        return "audio/mpeg";
    }
    if (n >= 2u && b[0] == 0xFFu && (b[1] & 0xE0u) == 0xE0u && (b[1] & 0x06u) != 0) {
        return "audio/mpeg";
    }
    if (n >= 12u && memcmp(b + 4u, "ftyp", 4u) == 0) {
        if (memcmp(b + 8u, "M4A ", 4u) == 0) {
            return "audio/mp4";
        }
        return "video/mp4";
    }
    if (n >= 4u && b[0] == 0x1Au && b[1] == 0x45u && b[2] == 0xDFu && b[3] == 0xA3u) {
        return "video/webm";
    }
    return NULL;
}

bool tg_media_mime_is_inline(const char *mime)
{
    return mime != NULL && tg_mime_is_inline_safe(tg_str(mime));
}

const char *tg_media_mime_extension(const char *mime)
{
    if (mime == NULL) {
        return "";
    }
    if (strcmp(mime, "video/mp4") == 0) {
        return ".mp4";
    }
    if (strcmp(mime, "video/webm") == 0) {
        return ".webm";
    }
    if (strcmp(mime, "audio/ogg") == 0) {
        return ".ogg";
    }
    if (strcmp(mime, "audio/mpeg") == 0) {
        return ".mp3";
    }
    if (strcmp(mime, "audio/mp4") == 0) {
        return ".m4a";
    }
    if (strcmp(mime, "audio/flac") == 0) {
        return ".flac";
    }
    if (strcmp(mime, "image/jpeg") == 0) {
        return ".jpg";
    }
    if (strcmp(mime, "image/png") == 0) {
        return ".png";
    }
    if (strcmp(mime, "image/webp") == 0) {
        return ".webp";
    }
    if (strcmp(mime, "image/gif") == 0) {
        return ".gif";
    }
    return "";
}

static bool parse_digits(const char *p, size_t len, uint64_t *out)
{
    if (p == NULL || len == 0) {
        return false;
    }
    uint64_t value = 0;
    for (size_t i = 0; i < len; i++) {
        if (p[i] < '0' || p[i] > '9') {
            return false;
        }
        const uint64_t digit = (uint64_t)(p[i] - '0');
        if (value > (UINT64_MAX - digit) / 10u) {
            return false;
        }
        value = value * 10u + digit;
    }
    *out = value;
    return true;
}

tg_media_range_result_t tg_media_parse_range(const char *value, uint64_t total, uint64_t *start,
                                             uint64_t *end)
{
    if (value == NULL) {
        return TG_MEDIA_RANGE_NONE;
    }
    while (*value == ' ' || *value == '\t') {
        value++;
    }
    if (strncasecmp(value, "bytes=", 6u) != 0) {
        return TG_MEDIA_RANGE_INVALID;
    }
    value += 6;
    while (*value == ' ' || *value == '\t') {
        value++;
    }
    if (strchr(value, ',') != NULL || total == 0) {
        return TG_MEDIA_RANGE_INVALID;
    }

    const char *dash = strchr(value, '-');
    if (dash == NULL) {
        return TG_MEDIA_RANGE_INVALID;
    }
    const size_t left_len = (size_t)(dash - value);
    const char *right = dash + 1;
    const char *right_end = right;
    while (*right_end != '\0' && *right_end != ' ' && *right_end != '\t') {
        right_end++;
    }
    const size_t right_len = (size_t)(right_end - right);

    uint64_t first = 0;
    uint64_t last = 0;
    if (left_len == 0) {
        uint64_t suffix = 0;
        if (!parse_digits(right, right_len, &suffix) || suffix == 0) {
            return TG_MEDIA_RANGE_INVALID;
        }
        if (suffix > total) {
            suffix = total;
        }
        first = total - suffix;
        last = total - 1u;
    } else {
        if (!parse_digits(value, left_len, &first) || first >= total) {
            return TG_MEDIA_RANGE_INVALID;
        }
        if (right_len == 0) {
            last = total - 1u;
        } else {
            if (!parse_digits(right, right_len, &last) || last < first) {
                return TG_MEDIA_RANGE_INVALID;
            }
            if (last >= total) {
                last = total - 1u;
            }
        }
    }
    if (start != NULL) {
        *start = first;
    }
    if (end != NULL) {
        *end = last;
    }
    return TG_MEDIA_RANGE_OK;
}

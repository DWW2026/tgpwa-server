/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tgpwa/log.h"
#include "tgpwa/vfs.h"

static int g_failures;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            g_failures++;                                                                          \
        }                                                                                          \
    } while (0)

static void test_add_and_find(void)
{
    tg_vfs_t *vfs = tg_vfs_create("1.4.2");
    CHECK(vfs != NULL);
    CHECK(strcmp(tg_vfs_version(vfs), "1.4.2") == 0);
    CHECK(tg_vfs_file_count(vfs) == 0);
    CHECK(tg_vfs_bytes(vfs) == 0);

    static const char html[] = "<!doctype html><title>tgpwa</title>";
    CHECK(tg_vfs_add_file(vfs, "/index.html", html, sizeof(html) - 1, "text/html", false) == TG_OK);

    uint8_t *js = malloc(4);
    CHECK(js != NULL);
    memcpy(js, "var ", 4);
    CHECK(tg_vfs_add_file_owned(vfs, "/assets/app.9f2c.js", js, 4, "text/javascript", true) ==
          TG_OK);

    CHECK(tg_vfs_file_count(vfs) == 2);
    CHECK(tg_vfs_bytes(vfs) == sizeof(html) - 1 + 4);

    const tg_vfs_file_t *file = tg_vfs_find(vfs, tg_str("/index.html"));
    CHECK(file != NULL);
    CHECK(file->size == sizeof(html) - 1);
    CHECK(memcmp(file->data, html, file->size) == 0);
    CHECK(strcmp(file->mime, "text/html") == 0);
    CHECK(!file->immutable);

    const tg_vfs_file_t *asset = tg_vfs_find(vfs, tg_str("/assets/app.9f2c.js"));
    CHECK(asset != NULL);
    CHECK(asset->immutable);

    CHECK(tg_vfs_find(vfs, tg_str("/missing")) == NULL);
    CHECK(tg_vfs_find(vfs, tg_str_n("/index.html", 5)) == NULL);

    tg_vfs_release(vfs);
}

static void test_rejects(void)
{
    tg_vfs_t *vfs = tg_vfs_create("1");
    CHECK(vfs != NULL);
    CHECK(tg_vfs_add_file(vfs, "/a.txt", "x", 1, "text/plain", false) == TG_OK);

    /* Дубликат пути. */
    CHECK(tg_vfs_add_file(vfs, "/a.txt", "y", 1, "text/plain", false) == TG_ERR_INVAL);

    /* Небезопасные пути. */
    CHECK(tg_vfs_add_file(vfs, "/../etc/passwd", "x", 1, "text/plain", false) == TG_ERR_INVAL);
    CHECK(tg_vfs_add_file(vfs, "relative.txt", "x", 1, "text/plain", false) == TG_ERR_INVAL);
    CHECK(tg_vfs_add_file(vfs, "/a//b", "x", 1, "text/plain", false) == TG_ERR_INVAL);
    CHECK(tg_vfs_add_file(vfs, "/a%2e%2e", "x", 1, "text/plain", false) == TG_ERR_INVAL);

    /* Нулевые аргументы. */
    CHECK(tg_vfs_add_file(NULL, "/a", "x", 1, "text/plain", false) == TG_ERR_INVAL);
    CHECK(tg_vfs_add_file(vfs, NULL, "x", 1, "text/plain", false) == TG_ERR_INVAL);

    tg_vfs_release(vfs);
}

static void test_copy_semantics(void)
{
    tg_vfs_t *vfs = tg_vfs_create("1");
    CHECK(vfs != NULL);

    char source[8] = "aaaaaa";
    CHECK(tg_vfs_add_file(vfs, "/copy.txt", source, 6, "text/plain", false) == TG_OK);
    memset(source, 'z', sizeof(source));

    const tg_vfs_file_t *file = tg_vfs_find(vfs, tg_str("/copy.txt"));
    CHECK(file != NULL && file->size == 6);
    CHECK(memcmp(file->data, "aaaaaa", 6) == 0);

    tg_vfs_release(vfs);
}

static void test_refcount(void)
{
    tg_vfs_t *vfs = tg_vfs_create("1");
    CHECK(vfs != NULL);
    CHECK(tg_vfs_add_file(vfs, "/x", "x", 1, "text/plain", false) == TG_OK);

    /* Один активный ответ держит VFS живым после снятия публикации. */
    tg_vfs_acquire(vfs);
    tg_vfs_release(vfs); /* refs: 2 -> 1, память ещё валидна */
    CHECK(tg_vfs_file_count(vfs) == 1);
    tg_vfs_release(vfs); /* refs: 1 -> 0, освобождение */

    /* nullptr безопасен. */
    tg_vfs_acquire(NULL);
    tg_vfs_release(NULL);
}

static void test_lock(void)
{
    tg_vfs_t *vfs = tg_vfs_create("1");
    CHECK(vfs != NULL);
    CHECK(tg_vfs_add_file(vfs, "/a", "abc", 3, "text/plain", false) == TG_OK);

    const tg_status_t st = tg_vfs_lock(vfs);
    if (st != TG_OK) {
        (void)fprintf(stderr, "note: mlock недоступен в этом окружении\n");
        CHECK(st == TG_ERR_IO);
    }
    /* Повторный вызов идемпотентен. */
    CHECK(tg_vfs_lock(vfs) == st);

    tg_vfs_release(vfs);
}

static void test_mime_whitelist(void)
{
    CHECK(tg_mime_is_inline_safe(tg_str("video/mp4")));
    CHECK(tg_mime_is_inline_safe(tg_str("IMAGE/JPEG")));
    CHECK(tg_mime_is_inline_safe(tg_str("audio/ogg")));
    CHECK(tg_mime_is_inline_safe(tg_str("image/webp")));

    CHECK(!tg_mime_is_inline_safe(tg_str("text/html")));
    CHECK(!tg_mime_is_inline_safe(tg_str("image/svg+xml")));
    CHECK(!tg_mime_is_inline_safe(tg_str("application/pdf")));
    CHECK(!tg_mime_is_inline_safe(tg_str("application/vnd.android.package-archive")));
    CHECK(!tg_mime_is_inline_safe(tg_str("")));
    CHECK(!tg_mime_is_inline_safe(tg_str("video/mp4; charset=x")));
}

int main(void)
{
    tg_log_set_level(TG_LOG_LEVEL_ERROR);

    test_add_and_find();
    test_rejects();
    test_copy_semantics();
    test_refcount();
    test_lock();
    test_mime_whitelist();

    if (g_failures != 0) {
        (void)fprintf(stderr, "%d failure(s)\n", g_failures);
        return EXIT_FAILURE;
    }
    (void)printf("all vfs tests passed\n");
    return EXIT_SUCCESS;
}

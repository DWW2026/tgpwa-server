/* SPDX-License-Identifier: AGPL-3.0-only */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include "tgpwa/httpd.h"
#include "tgpwa/media.h"
#include "tgpwa/vfs.h"

static int g_failures;

#define CHECK(cond)                                                                     \
    do {                                                                                \
        if (!(cond)) {                                                                  \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
            g_failures++;                                                               \
        }                                                                               \
    } while (0)

static void write_file(const char *path, const void *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL) {
        return;
    }
    (void)fwrite(data, 1, len, f);
    (void)fclose(f);
}

static void test_range(void)
{
    uint64_t start = 0;
    uint64_t end = 0;
    CHECK(tg_media_parse_range(NULL, 100, &start, &end) == TG_MEDIA_RANGE_NONE);

    CHECK(tg_media_parse_range("bytes=0-9", 100, &start, &end) == TG_MEDIA_RANGE_OK);
    CHECK(start == 0 && end == 9);
    CHECK(tg_media_parse_range("bytes=10-", 100, &start, &end) == TG_MEDIA_RANGE_OK);
    CHECK(start == 10 && end == 99);
    CHECK(tg_media_parse_range("bytes=-10", 100, &start, &end) == TG_MEDIA_RANGE_OK);
    CHECK(start == 90 && end == 99);
    CHECK(tg_media_parse_range("bytes=90-200", 100, &start, &end) == TG_MEDIA_RANGE_OK);
    CHECK(start == 90 && end == 99);

    CHECK(tg_media_parse_range("bytes=100-101", 100, &start, &end) == TG_MEDIA_RANGE_INVALID);
    CHECK(tg_media_parse_range("bytes=0-1,3-4", 100, &start, &end) ==
          TG_MEDIA_RANGE_INVALID);
    CHECK(tg_media_parse_range("bytes=-0", 100, &start, &end) == TG_MEDIA_RANGE_INVALID);
    CHECK(tg_media_parse_range("bytes=5-4", 100, &start, &end) == TG_MEDIA_RANGE_INVALID);
    CHECK(tg_media_parse_range("bytes=abc", 100, &start, &end) == TG_MEDIA_RANGE_INVALID);
    CHECK(tg_media_parse_range("bytes=0-0", 0, &start, &end) == TG_MEDIA_RANGE_INVALID);
}

static void test_registry_and_mime(const char *files_dir)
{
    char png_path[1024];
    char jpeg_path[1024];
    char mp4_path[1024];
    char text_path[1024];
    (void)snprintf(png_path, sizeof(png_path), "%s/100", files_dir);
    (void)snprintf(jpeg_path, sizeof(jpeg_path), "%s/101", files_dir);
    (void)snprintf(mp4_path, sizeof(mp4_path), "%s/102", files_dir);
    (void)snprintf(text_path, sizeof(text_path), "%s/103", files_dir);

    uint8_t png[32] = { 0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n' };
    uint8_t jpeg[32] = { 0xFF, 0xD8, 0xFF, 0xE0 };
    uint8_t mp4[32] = { 0, 0, 0, 0x18, 'f', 't', 'y', 'p', 'i', 's', 'o', 'm' };
    uint8_t text[32] = "plain text, not media";
    write_file(png_path, png, sizeof(png));
    write_file(jpeg_path, jpeg, sizeof(jpeg));
    write_file(mp4_path, mp4, sizeof(mp4));
    write_file(text_path, text, sizeof(text));

    CHECK(strcmp(tg_media_sniff_mime(png_path), "image/png") == 0);
    CHECK(strcmp(tg_media_sniff_mime(jpeg_path), "image/jpeg") == 0);
    CHECK(strcmp(tg_media_sniff_mime(mp4_path), "video/mp4") == 0);
    CHECK(tg_media_sniff_mime(text_path) == NULL);
    CHECK(tg_media_mime_is_inline("image/png"));
    CHECK(tg_media_mime_is_inline("video/mp4"));
    CHECK(!tg_media_mime_is_inline("application/octet-stream"));
    CHECK(strcmp(tg_media_mime_extension("image/png"), ".png") == 0);

    tg_media_t *media = tg_media_create();
    CHECK(media != NULL);
    tg_media_set_root(media, files_dir);

    char json[2048];
    (void)snprintf(json, sizeof(json),
                   "{\"@type\":\"updateFile\",\"file\":{\"@type\":\"file\",\"id\":100,"
                   "\"size\":32,\"local\":{\"@type\":\"localFile\",\"path\":\"%s\","
                   "\"is_downloading_completed\":true}}}",
                   png_path);
    CHECK(tg_media_apply_update(media, json, strlen(json)));

    char path[TG_MEDIA_PATH_MAX];
    uint64_t size = 0;
    CHECK(tg_media_lookup(media, 100, path, sizeof(path), &size));
    CHECK(strcmp(path, png_path) == 0);
    CHECK(size == sizeof(png));

    /* Файл ещё не скачан — отдавать нельзя. */
    (void)snprintf(json, sizeof(json),
                   "{\"@type\":\"file\",\"id\":101,\"size\":32,\"local\":{\"@type\":"
                   "\"localFile\",\"path\":\"%s\",\"is_downloading_completed\":false}}",
                   jpeg_path);
    CHECK(tg_media_apply_update(media, json, strlen(json)));
    CHECK(!tg_media_lookup(media, 101, path, sizeof(path), &size));
    /* Новые записи не должны вытеснять уже готовые при свободных слотах. */
    CHECK(tg_media_lookup(media, 100, path, sizeof(path), &size));

    /* Путь вне files_directory отклоняется, даже если файл существует. */
    (void)snprintf(json, sizeof(json),
                   "{\"@type\":\"file\",\"id\":102,\"size\":32,\"local\":{\"@type\":"
                   "\"localFile\",\"path\":\"/etc/passwd\","
                   "\"is_downloading_completed\":true}}");
    CHECK(tg_media_apply_update(media, json, strlen(json)));
    CHECK(!tg_media_lookup(media, 102, path, sizeof(path), &size));

    /* Посторонние сообщения не разбираются. */
    CHECK(!tg_media_apply_update(media, "{\"@type\":\"updateNewMessage\"}", 27));

    tg_media_destroy(media);
}

typedef struct {
    tg_httpd_t *srv;
    volatile sig_atomic_t stop;
} server_arg_t;

static void *server_thread(void *p)
{
    server_arg_t *arg = p;
    (void)tg_httpd_run(arg->srv, &arg->stop);
    return NULL;
}

static int connect_port(uint16_t port)
{
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        (void)close(fd);
        return -1;
    }
    struct timeval tv = { 2, 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return fd;
}

static bool send_all(int fd, const void *data, size_t len)
{
    const uint8_t *p = data;
    size_t off = 0;
    while (off < len) {
        const ssize_t n = send(fd, p + off, len - off, 0);
        if (n <= 0) {
            return false;
        }
        off += (size_t)n;
    }
    return true;
}

static size_t request(uint16_t port, const char *raw, char *out, size_t out_size)
{
    const int fd = connect_port(port);
    if (fd < 0) {
        return 0;
    }
    if (!send_all(fd, raw, strlen(raw))) {
        (void)close(fd);
        return 0;
    }
    size_t total = 0;
    while (total + 1u < out_size) {
        const ssize_t n = recv(fd, out + total, out_size - 1u - total, 0);
        if (n <= 0) {
            break;
        }
        total += (size_t)n;
    }
    out[total] = '\0';
    (void)close(fd);
    return total;
}

static const char *body_of(const char *resp, size_t len, size_t *body_len)
{
    const char *p = strstr(resp, "\r\n\r\n");
    if (p == NULL) {
        *body_len = 0;
        return resp + len;
    }
    p += 4;
    *body_len = len - (size_t)(p - resp);
    return p;
}

static void test_http(const char *files_dir, const char *web_dir)
{
    char png_path[1024];
    char text_path[1024];
    (void)snprintf(png_path, sizeof(png_path), "%s/200", files_dir);
    (void)snprintf(text_path, sizeof(text_path), "%s/201", files_dir);
    uint8_t png[32] = { 0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n', 1, 2, 3, 4 };
    uint8_t text[32] = "not a media payload";
    write_file(png_path, png, sizeof(png));
    write_file(text_path, text, sizeof(text));

    tg_media_t *media = tg_media_create();
    CHECK(media != NULL);
    tg_media_set_root(media, files_dir);
    char json[2048];
    (void)snprintf(json, sizeof(json),
                   "{\"@type\":\"updateFile\",\"file\":{\"@type\":\"file\",\"id\":200,"
                   "\"size\":32,\"local\":{\"@type\":\"localFile\",\"path\":\"%s\","
                   "\"is_downloading_completed\":true}}}",
                   png_path);
    CHECK(tg_media_apply_update(media, json, strlen(json)));
    (void)snprintf(json, sizeof(json),
                   "{\"@type\":\"updateFile\",\"file\":{\"@type\":\"file\",\"id\":201,"
                   "\"size\":32,\"local\":{\"@type\":\"localFile\",\"path\":\"%s\","
                   "\"is_downloading_completed\":true}}}",
                   text_path);
    CHECK(tg_media_apply_update(media, json, strlen(json)));

    tg_vfs_t *vfs = NULL;
    CHECK(tg_vfs_load_dir(web_dir, &vfs) == TG_OK);
    CHECK(vfs != NULL);

    tg_httpd_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.host = "127.0.0.1";
    cfg.port = 0;
    cfg.vfs = vfs;
    cfg.media = media;
    tg_httpd_t *srv = tg_httpd_create(&cfg);
    CHECK(srv != NULL);
    if (srv == NULL) {
        tg_vfs_release(vfs);
        tg_media_destroy(media);
        return;
    }

    const uint16_t port = tg_httpd_port(srv);
    CHECK(port != 0);
    server_arg_t arg = { srv, 0 };
    pthread_t thread;
    CHECK(pthread_create(&thread, NULL, server_thread, &arg) == 0);
    (void)usleep(50000);

    char resp[8192];
    size_t len = request(port,
                         "GET /media/200 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", resp,
                         sizeof(resp));
    CHECK(len > 0);
    CHECK(strstr(resp, "HTTP/1.1 200 OK") != NULL);
    CHECK(strstr(resp, "Content-Type: image/png") != NULL);
    CHECK(strstr(resp, "Content-Disposition: inline") != NULL);
    size_t body_len = 0;
    const char *body = body_of(resp, len, &body_len);
    CHECK(body_len == sizeof(png));
    CHECK(memcmp(body, png, sizeof(png)) == 0);

    len = request(port,
                  "GET /media/200 HTTP/1.1\r\nHost: x\r\nRange: bytes=0-7\r\n"
                  "Connection: close\r\n\r\n",
                  resp, sizeof(resp));
    CHECK(strstr(resp, "HTTP/1.1 206 Partial Content") != NULL);
    CHECK(strstr(resp, "Content-Range: bytes 0-7/32") != NULL);
    body = body_of(resp, len, &body_len);
    CHECK(body_len == 8);
    CHECK(memcmp(body, png, 8) == 0);

    len = request(port,
                  "GET /media/200 HTTP/1.1\r\nHost: x\r\nRange: bytes=40-50\r\n"
                  "Connection: close\r\n\r\n",
                  resp, sizeof(resp));
    CHECK(strstr(resp, "HTTP/1.1 416 Range Not Satisfiable") != NULL);
    CHECK(strstr(resp, "Content-Range: bytes */32") != NULL);

    len = request(port,
                  "GET /download/201 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", resp,
                  sizeof(resp));
    CHECK(strstr(resp, "HTTP/1.1 200 OK") != NULL);
    CHECK(strstr(resp, "Content-Type: application/octet-stream") != NULL);
    CHECK(strstr(resp, "Content-Disposition: attachment") != NULL);

    len = request(port,
                  "GET /media/201 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", resp,
                  sizeof(resp));
    CHECK(strstr(resp, "HTTP/1.1 415 Unsupported Media Type") != NULL);

    len = request(port,
                  "GET /media/999 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", resp,
                  sizeof(resp));
    CHECK(strstr(resp, "HTTP/1.1 404 Not Found") != NULL);
    CHECK(strstr(resp, "file_not_ready") != NULL);

    len = request(port,
                  "HEAD /media/200 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", resp,
                  sizeof(resp));
    CHECK(strstr(resp, "HTTP/1.1 200 OK") != NULL);
    CHECK(strstr(resp, "Content-Length: 32") != NULL);
    body_of(resp, len, &body_len);
    CHECK(body_len == 0);

    arg.stop = 1;
    (void)pthread_join(thread, NULL);
    tg_httpd_destroy(srv);
    tg_vfs_release(vfs);
    tg_media_destroy(media);
}

int main(void)
{
    char dir[] = "/tmp/tgpwa-media-test-XXXXXX";
    if (mkdtemp(dir) == NULL) {
        (void)fprintf(stderr, "test_media: mkdtemp failed\n");
        return 1;
    }
    char files_dir[512];
    char web_dir[512];
    (void)snprintf(files_dir, sizeof(files_dir), "%s/files", dir);
    (void)snprintf(web_dir, sizeof(web_dir), "%s/web", dir);
    (void)mkdir(files_dir, 0755);
    (void)mkdir(web_dir, 0755);
    char index_path[1024];
    (void)snprintf(index_path, sizeof(index_path), "%s/index.html", web_dir);
    write_file(index_path, "<!doctype html><title>t</title>", 27);

    test_range();
    test_registry_and_mime(files_dir);
    test_http(files_dir, web_dir);

    if (g_failures != 0) {
        (void)fprintf(stderr, "test_media: %d failure(s)\n", g_failures);
        return 1;
    }
    return 0;
}

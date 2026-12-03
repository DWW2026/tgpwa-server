/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/httpd.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "tgpwa/http.h"
#include "tgpwa/json.h"
#include "tgpwa/log.h"
#include "tgpwa/media.h"
#include "tgpwa/secure.h"
#include "tgpwa/timer.h"
#include "tgpwa/util.h"
#include "tgpwa/ws.h"
#include "tgpwa/ws_pending.h"

/* Выходной буфер вмещает заголовки, WS-кадр (до 64 КБ) и обёртку ответа
 * TDLib, поэтому заметно больше сетевого лимита входящего сообщения. */
#define TG_HTTPD_OUT_MAX (TG_HTTPD_WS_MAX_PAYLOAD + 16u * 1024u)
#define TG_HTTPD_FILE_MAX (16u * 1024u * 1024u)
#define TG_HTTPD_TOTAL_MAX (64u * 1024u * 1024u)
#define TG_HTTPD_DIR_MAX_DEPTH 8u
#define TG_HTTPD_IDLE_MS 60000u
#define TG_HTTPD_PING_MS 30000u
#define TG_HTTPD_TICK_MS 60000u
#define TG_HTTPD_PENDING_MAX 256u

/* Кэшировать навсегда можно только версионированное имя вида
 * app.<8+ hex>.js: при изменении файла меняется и URL. Нехэшированные
 * ассеты (app.js, app.css) обязаны перепроверяться по ETag, иначе
 * обновление PWA не доедет до браузера. */
static bool path_is_immutable(const char *rel_path)
{
    if (rel_path == NULL) {
        return false;
    }
    const char *base = strrchr(rel_path, '/');
    base = (base != NULL) ? base + 1 : rel_path;
    for (const char *p = strchr(base, '.'); p != NULL; p = strchr(p + 1, '.')) {
        const char *hash = p + 1;
        size_t n = 0;
        while (isxdigit((unsigned char)hash[n])) {
            n++;
        }
        if (n >= 8u && hash[n] == '.' && hash[n + 1u] != '\0') {
            return true;
        }
    }
    return false;
}
#define TG_HTTPD_PENDING_TTL_MS 60000u
#define TG_HTTPD_LOGIN_WINDOW_MS 300000u
#define TG_HTTPD_LOGIN_MAX_ATTEMPTS 5u
#define TG_HTTPD_LOGIN_SLOTS 64u

typedef struct {
    int fd;
    bool ws;
    bool closing;          /* закрыть после отправки текущего ответа */
    bool keep_alive;
    char peer_ip[INET_ADDRSTRLEN];
    char in[TG_HTTPD_REQUEST_MAX];
    size_t in_len;
    char out[TG_HTTPD_OUT_MAX];
    size_t out_len;
    size_t out_off;
    const uint8_t *file;
    size_t file_len;
    size_t file_off;
    int file_fd;          /* медиа из кэша TDLib: отдаётся sendfile() */
    off_t file_send_off;
    off_t file_send_end;
    uint64_t last_active_ms;
    int ping_misses;
} conn_t;

typedef struct {
    char ip[INET_ADDRSTRLEN];
    uint64_t window_ms;
    unsigned attempts;
    bool used;
} login_attempt_t;

struct tg_httpd {
    int epfd;
    int listen_fd;
    int timer_fd;
    int tdlib_fd;
    uint16_t port;
    tg_vfs_t *vfs;
    char origin[256];
    bool have_origin;
    tg_license_state_t *license;
    tg_tdlib_worker_t *tdlib;
    tg_tdlib_router_t *router;
    tg_auth_t *auth;
    tg_media_t *media;
    tg_push_t *push;
    const tg_password_t *password;
    tg_session_store_t *sessions;
    tg_ws_pending_t *pending;
    login_attempt_t logins[TG_HTTPD_LOGIN_SLOTS];
    tg_httpd_tick_fn tick;
    void *tick_user;
    tg_httpd_billing_history_fn billing_history;
    void *billing_history_user;
    uint64_t last_tick_ms;
    conn_t *conns[TG_HTTPD_MAX_CONN];
};

/* ------------------------------------------------------------------------- */
/* Мелкие помощники                                                          */
/* ------------------------------------------------------------------------- */

static const char *mime_for_path(const char *path)
{
    const char *dot = strrchr(path, '.');
    if (dot == NULL) {
        return "application/octet-stream";
    }
    if (strcmp(dot, ".html") == 0) {
        return "text/html; charset=utf-8";
    }
    if (strcmp(dot, ".js") == 0 || strcmp(dot, ".mjs") == 0) {
        return "text/javascript; charset=utf-8";
    }
    if (strcmp(dot, ".css") == 0) {
        return "text/css; charset=utf-8";
    }
    if (strcmp(dot, ".json") == 0 || strcmp(dot, ".webmanifest") == 0) {
        return "application/json; charset=utf-8";
    }
    if (strcmp(dot, ".svg") == 0) {
        return "image/svg+xml";
    }
    if (strcmp(dot, ".png") == 0) {
        return "image/png";
    }
    if (strcmp(dot, ".jpg") == 0 || strcmp(dot, ".jpeg") == 0) {
        return "image/jpeg";
    }
    if (strcmp(dot, ".webp") == 0) {
        return "image/webp";
    }
    if (strcmp(dot, ".ico") == 0) {
        return "image/x-icon";
    }
    if (strcmp(dot, ".woff2") == 0) {
        return "font/woff2";
    }
    if (strcmp(dot, ".txt") == 0) {
        return "text/plain; charset=utf-8";
    }
    if (strcmp(dot, ".map") == 0) {
        return "application/json; charset=utf-8";
    }
    return "application/octet-stream";
}

static void conn_close(tg_httpd_t *srv, conn_t *c)
{
    if (c->file_fd >= 0) {
        (void)close(c->file_fd);
        c->file_fd = -1;
    }
    for (size_t i = 0; i < TG_HTTPD_MAX_CONN; i++) {
        if (srv->conns[i] == c) {
            srv->conns[i] = NULL;
            break;
        }
    }
    tg_ws_pending_remove_conn(srv->pending, c);
    (void)epoll_ctl(srv->epfd, EPOLL_CTL_DEL, c->fd, NULL);
    (void)close(c->fd);
    free(c);
}

static void conn_mark_closing(conn_t *c)
{
    c->closing = true;
    c->keep_alive = false;
}

static void conn_reset_body(conn_t *c)
{
    if (c->file_fd >= 0) {
        (void)close(c->file_fd);
        c->file_fd = -1;
    }
    c->file = NULL;
    c->file_len = 0;
    c->file_off = 0;
    c->file_send_off = 0;
    c->file_send_end = 0;
}

/* Добавляет данные в выходной буфер; false при переполнении. */
static bool out_append(conn_t *c, const void *data, size_t len)
{
    if (c->out_len + len > sizeof(c->out)) {
        return false;
    }
    memcpy(c->out + c->out_len, data, len);
    c->out_len += len;
    return true;
}

static bool out_printf(conn_t *c, const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof(buf)) {
        return false;
    }
    return out_append(c, buf, (size_t)n);
}

/* Заголовки ответа. body_len — Content-Length; file отдаётся отдельно. */
static bool write_headers(conn_t *c, int status, const char *content_type, size_t body_len,
                          const char *cache_control, const char *etag, const char *encoding)
{
    conn_reset_body(c);
    c->out_len = 0;
    c->out_off = 0;
    if (!out_printf(c, "HTTP/1.1 %d %s\r\n", status, tg_http_status_reason(status))) {
        return false;
    }
    const char *conn_hdr = c->keep_alive ? "keep-alive" : "close";
    if (!out_printf(c,
                    "X-Content-Type-Options: nosniff\r\n"
                    "X-Frame-Options: DENY\r\n"
                    "Referrer-Policy: no-referrer\r\n"
                    "Content-Security-Policy: default-src 'self'; img-src 'self' data:; "
                    "media-src 'self'; connect-src 'self'; script-src 'self'; "
                    "style-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
                    "form-action 'self'\r\n"
                    "Connection: %s\r\n"
                    "Content-Length: %zu\r\n",
                    conn_hdr, body_len)) {
        return false;
    }
    if (content_type != NULL && !out_printf(c, "Content-Type: %s\r\n", content_type)) {
        return false;
    }
    if (cache_control != NULL && !out_printf(c, "Cache-Control: %s\r\n", cache_control)) {
        return false;
    }
    if (etag != NULL && !out_printf(c, "ETag: \"%s\"\r\n", etag)) {
        return false;
    }
    if (encoding != NULL) {
        if (!out_printf(c, "Content-Encoding: %s\r\nVary: Accept-Encoding\r\n", encoding)) {
            return false;
        }
    }
    return out_append(c, "\r\n", 2u);
}

static bool send_simple(conn_t *c, int status, const char *json, bool close_after)
{
    if (!write_headers(c, status, "application/json; charset=utf-8", strlen(json), "no-store",
                       NULL, NULL)) {
        conn_mark_closing(c);
        return false;
    }
    if (!out_append(c, json, strlen(json))) {
        conn_mark_closing(c);
        return false;
    }
    if (close_after) {
        conn_mark_closing(c);
    }
    return true;
}

static bool send_error(conn_t *c, int status, const char *code, bool close_after)
{
    char body[256];
    const int n = snprintf(body, sizeof(body), "{\"error\":\"%s\"}", code);
    if (n < 0 || (size_t)n >= sizeof(body)) {
        return send_simple(c, 500, "{\"error\":\"internal\"}", true);
    }
    return send_simple(c, status, body, close_after);
}

static bool token_in_header(tg_str_t value, const char *token)
{
    size_t start = 0;
    while (start < value.len) {
        size_t end = start;
        while (end < value.len && value.data[end] != ',') {
            end++;
        }
        size_t a = start;
        size_t b = end;
        while (a < b && (value.data[a] == ' ' || value.data[a] == '\t')) {
            a++;
        }
        while (b > a && (value.data[b - 1u] == ' ' || value.data[b - 1u] == '\t')) {
            b--;
        }
        if (b - a == strlen(token) && memcmp(value.data + a, token, b - a) == 0) {
            return true;
        }
        start = end + 1u;
    }
    return false;
}

/* ------------------------------------------------------------------------- */
/* Cookie-сессии и rate limit логина                                         */
/* ------------------------------------------------------------------------- */

/* Ищет cookie по имени в заголовке Cookie. Значение копируется в out. */
static bool cookie_get(const tg_http_request_t *req, const char *name, char *out, size_t out_size)
{
    tg_str_t header;
    if (!tg_http_header_get(req, "Cookie", &header) || out_size == 0) {
        return false;
    }
    const size_t name_len = strlen(name);
    size_t i = 0;
    while (i < header.len) {
        while (i < header.len && (header.data[i] == ';' || header.data[i] == ' ' ||
                                  header.data[i] == '\t')) {
            i++;
        }
        const size_t start = i;
        while (i < header.len && header.data[i] != ';') {
            i++;
        }
        size_t end = i;
        while (end > start && (header.data[end - 1u] == ' ' || header.data[end - 1u] == '\t')) {
            end--;
        }
        if (end > start + name_len && header.data[start + name_len] == '=' &&
            memcmp(header.data + start, name, name_len) == 0) {
            const size_t value_start = start + name_len + 1u;
            const size_t value_len = end - value_start;
            if (value_len == 0 || value_len >= out_size) {
                return false;
            }
            memcpy(out, header.data + value_start, value_len);
            out[value_len] = '\0';
            return true;
        }
    }
    return false;
}

/* Клиентский IP: peer для прямых соединений, X-Forwarded-For — только когда
 * соединение пришло с loopback (Caddy). Значение валидируется по charset. */
static void request_client_ip(const conn_t *c, const tg_http_request_t *req, char *out,
                              size_t out_size)
{
    (void)tg_strlcpy(out, c->peer_ip, out_size);
    const bool loopback = strcmp(c->peer_ip, "127.0.0.1") == 0 || strcmp(c->peer_ip, "::1") == 0;
    if (!loopback) {
        return;
    }
    tg_str_t xff;
    if (!tg_http_header_get(req, "X-Forwarded-For", &xff) || xff.len == 0 || xff.len >= 64u) {
        return;
    }
    size_t end = 0;
    while (end < xff.len && xff.data[end] != ',' && xff.data[end] != ' ') {
        end++;
    }
    if (end == 0 || end >= out_size) {
        return;
    }
    for (size_t i = 0; i < end; i++) {
        const char ch = (char)xff.data[i];
        const bool ok = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
                        (ch >= 'A' && ch <= 'F') || ch == '.' || ch == ':';
        if (!ok) {
            return;
        }
    }
    memcpy(out, xff.data, end);
    out[end] = '\0';
}

/* true — запрос авторизован либо аутентификация PWA отключена. */
static bool request_session_ok(tg_httpd_t *srv, const tg_http_request_t *req)
{
    if (srv->sessions == NULL) {
        return true;
    }
    char sid[TG_SESSION_TOKEN_STRLEN];
    if (!cookie_get(req, "sid", sid, sizeof(sid))) {
        return false;
    }
    return tg_session_check(srv->sessions, sid, tg_now_mono_ms());
}

static login_attempt_t *login_slot(tg_httpd_t *srv, const char *ip, uint64_t now_ms)
{
    login_attempt_t *free_slot = NULL;
    login_attempt_t *oldest = NULL;
    for (size_t i = 0; i < TG_HTTPD_LOGIN_SLOTS; i++) {
        login_attempt_t *slot = &srv->logins[i];
        if (slot->used && strcmp(slot->ip, ip) == 0) {
            if (now_ms > slot->window_ms &&
                now_ms - slot->window_ms >= TG_HTTPD_LOGIN_WINDOW_MS) {
                slot->window_ms = now_ms;
                slot->attempts = 0;
            }
            return slot;
        }
        if (!slot->used && free_slot == NULL) {
            free_slot = slot;
        }
        if (slot->used && (oldest == NULL || slot->window_ms < oldest->window_ms)) {
            oldest = slot;
        }
    }
    login_attempt_t *slot = (free_slot != NULL) ? free_slot : oldest;
    if (slot == NULL) {
        return NULL;
    }
    memset(slot, 0, sizeof(*slot));
    (void)tg_strlcpy(slot->ip, ip, sizeof(slot->ip));
    slot->window_ms = now_ms;
    slot->used = true;
    return slot;
}

static bool login_allowed(tg_httpd_t *srv, const char *ip, uint64_t now_ms, uint32_t *retry_after_s)
{
    login_attempt_t *slot = login_slot(srv, ip, now_ms);
    if (slot == NULL) {
        return true;
    }
    if (slot->attempts < TG_HTTPD_LOGIN_MAX_ATTEMPTS) {
        return true;
    }
    if (retry_after_s != NULL) {
        const uint64_t elapsed = (now_ms > slot->window_ms) ? now_ms - slot->window_ms : 0;
        const uint64_t left_ms = (elapsed >= TG_HTTPD_LOGIN_WINDOW_MS)
                                     ? 1u
                                     : TG_HTTPD_LOGIN_WINDOW_MS - elapsed;
        *retry_after_s = (uint32_t)((left_ms + 999u) / 1000u);
    }
    return false;
}

static void login_record_failure(tg_httpd_t *srv, const char *ip, uint64_t now_ms)
{
    login_attempt_t *slot = login_slot(srv, ip, now_ms);
    if (slot != NULL && slot->attempts < UINT32_MAX) {
        slot->attempts++;
    }
}

static void login_clear(tg_httpd_t *srv, const char *ip, uint64_t now_ms)
{
    login_attempt_t *slot = login_slot(srv, ip, now_ms);
    if (slot != NULL) {
        slot->attempts = 0;
    }
}

static bool write_security_headers(conn_t *c)
{
    return out_printf(c,
                      "X-Content-Type-Options: nosniff\r\n"
                      "X-Frame-Options: DENY\r\n"
                      "Referrer-Policy: no-referrer\r\n"
                      "Content-Security-Policy: default-src 'self'; img-src 'self' data:; "
                      "media-src 'self'; connect-src 'self'; script-src 'self'; "
                      "style-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
                      "form-action 'self'\r\n");
}

static bool send_login_ok(conn_t *c, const char *token)
{
    c->out_len = 0;
    c->out_off = 0;
    c->file = NULL;
    if (!out_printf(c, "HTTP/1.1 204 No Content\r\n") || !write_security_headers(c) ||
        !out_printf(c,
                    "Set-Cookie: sid=%s; HttpOnly; Secure; SameSite=Strict; Path=/; "
                    "Max-Age=604800\r\n"
                    "Cache-Control: no-store\r\n"
                    "Connection: %s\r\n"
                    "Content-Length: 0\r\n\r\n",
                    token, c->keep_alive ? "keep-alive" : "close")) {
        conn_mark_closing(c);
        return false;
    }
    if (!c->keep_alive) {
        conn_mark_closing(c);
    }
    return true;
}

static bool send_login_rate_limited(conn_t *c, uint32_t retry_after_s)
{
    static const char body[] = "{\"error\":\"rate_limited\"}";
    c->out_len = 0;
    c->out_off = 0;
    c->file = NULL;
    if (!out_printf(c, "HTTP/1.1 429 Too Many Requests\r\n") || !write_security_headers(c) ||
        !out_printf(c,
                    "Content-Type: application/json; charset=utf-8\r\n"
                    "Cache-Control: no-store\r\n"
                    "Retry-After: %u\r\n"
                    "Connection: %s\r\n"
                    "Content-Length: %zu\r\n\r\n",
                    retry_after_s, c->keep_alive ? "keep-alive" : "close", sizeof(body) - 1u) ||
        !out_append(c, body, sizeof(body) - 1u)) {
        conn_mark_closing(c);
        return false;
    }
    if (!c->keep_alive) {
        conn_mark_closing(c);
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* Отправка                                                                  */
/* ------------------------------------------------------------------------- */

/* Возвращает false при фатальной ошибке сокета. */
static bool conn_flush(tg_httpd_t *srv, conn_t *c)
{
    (void)srv;
    while (c->out_off < c->out_len) {
        const ssize_t n = send(c->fd, c->out + c->out_off, c->out_len - c->out_off, MSG_NOSIGNAL);
        if (n > 0) {
            c->out_off += (size_t)n;
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return true;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    c->out_off = 0;
    c->out_len = 0;

    while (c->file != NULL && c->file_off < c->file_len) {
        const ssize_t n = send(c->fd, c->file + c->file_off, c->file_len - c->file_off,
                               MSG_NOSIGNAL);
        if (n > 0) {
            c->file_off += (size_t)n;
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return true;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    c->file = NULL;
    c->file_len = 0;
    c->file_off = 0;

    while (c->file_fd >= 0 && c->file_send_off < c->file_send_end) {
        size_t count = (size_t)(c->file_send_end - c->file_send_off);
        if (count > (1u << 30)) {
            count = 1u << 30;
        }
        const ssize_t n = sendfile(c->fd, c->file_fd, &c->file_send_off, count);
        if (n > 0) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return true;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    if (c->file_fd >= 0) {
        (void)close(c->file_fd);
        c->file_fd = -1;
    }
    return true;
}

static bool conn_output_pending(const conn_t *c)
{
    return c->out_off < c->out_len || (c->file != NULL && c->file_off < c->file_len) ||
           c->file_fd >= 0;
}

/* ------------------------------------------------------------------------- */
/* WebSocket                                                                 */
/* ------------------------------------------------------------------------- */

static bool ws_send_frame(conn_t *c, tg_ws_opcode_t opcode, const void *payload, size_t len)
{
    uint8_t frame[TG_HTTPD_WS_MAX_PAYLOAD + 16u];
    size_t frame_len = 0;
    if (tg_ws_build_frame(frame, sizeof(frame), opcode, true, payload, len, &frame_len) != TG_OK) {
        return false;
    }
    return out_append(c, frame, frame_len);
}

static bool ws_send_close(conn_t *c, uint16_t code)
{
    uint8_t payload[2] = { (uint8_t)(code >> 8), (uint8_t)(code & 0xffu) };
    const bool ok = ws_send_frame(c, TG_WS_OP_CLOSE, payload, sizeof(payload));
    conn_mark_closing(c);
    return ok;
}

static void ws_send_error_reply(conn_t *c, bool have_id, uint64_t id, int code,
                                const char *message, uint32_t retry_after_ms)
{
    char reply[320];
    int n;
    if (have_id && retry_after_ms > 0) {
        n = snprintf(reply, sizeof(reply),
                     "{\"id\":%llu,\"ok\":false,\"error\":{\"code\":%d,\"message\":\"%s\","
                     "\"retry_after_ms\":%u}}",
                     (unsigned long long)id, code, message, retry_after_ms);
    } else if (have_id) {
        n = snprintf(reply, sizeof(reply),
                     "{\"id\":%llu,\"ok\":false,\"error\":{\"code\":%d,\"message\":\"%s\"}}",
                     (unsigned long long)id, code, message);
    } else {
        n = snprintf(reply, sizeof(reply),
                     "{\"ok\":false,\"error\":{\"code\":%d,\"message\":\"%s\"}}", code, message);
    }
    if (n < 0 || (size_t)n >= sizeof(reply) ||
        !ws_send_frame(c, TG_WS_OP_TEXT, reply, (size_t)n)) {
        conn_mark_closing(c);
    }
}

static void ws_handle_text(tg_httpd_t *srv, conn_t *c, const uint8_t *data, size_t len)
{
    if (srv->tdlib == NULL || srv->router == NULL || !tg_tdlib_worker_has_backend(srv->tdlib) ||
        !tg_tdlib_worker_running(srv->tdlib)) {
        uint64_t request_id = 0;
        const bool has_id = tg_tdlib_router_request_id((const char *)data, len, &request_id);
        ws_send_error_reply(c, has_id, request_id, 503, "tdlib_not_ready", 0);
        return;
    }

    tg_tdlib_decision_t decision;
    const uint64_t now_ms = tg_now_mono_ms();
    if (!tg_tdlib_router_check(srv->router, (const char *)data, len, now_ms, &decision)) {
        ws_send_error_reply(c, decision.id != 0, decision.id, decision.error_code,
                            decision.error != NULL ? decision.error : "bad_request",
                            decision.retry_after_ms);
        return;
    }

    if (srv->auth != NULL && !tg_auth_method_allowed(srv->auth, decision.method)) {
        ws_send_error_reply(c, true, decision.id, 409, "invalid_state", 0);
        return;
    }

    char request[TG_HTTPD_WS_MAX_PAYLOAD + 256u];
    size_t request_len = 0;
    if (tg_tdlib_router_prepare(&decision, (const char *)data, len, request, sizeof(request),
                                &request_len) != TG_OK) {
        ws_send_error_reply(c, true, decision.id, 400, "bad_request", 0);
        return;
    }

    /* Регистрируем ожидание до submit: воркер может ответить сразу. */
    (void)tg_ws_pending_add(srv->pending, decision.id, c, tg_now_mono_ms());
    const tg_status_t st = tg_tdlib_submit(srv->tdlib, request, request_len);
    if (st != TG_OK) {
        (void)tg_ws_pending_remove(srv->pending, decision.id);
    }
    if (st == TG_ERR_AGAIN) {
        ws_send_error_reply(c, true, decision.id, 429, "rate_limited", 1000);
    } else if (st != TG_OK) {
        ws_send_error_reply(c, true, decision.id, 503, "tdlib_not_ready", 0);
    }
}

static bool ws_handshake(tg_httpd_t *srv, conn_t *c, const tg_http_request_t *req)
{
    if (!tg_http_header_has_token(req, "Upgrade", "websocket") ||
        !tg_http_header_has_token(req, "Connection", "Upgrade")) {
        return send_error(c, 400, "bad_request", true);
    }
    tg_str_t version;
    if (!tg_http_header_get(req, "Sec-WebSocket-Version", &version) ||
        !tg_str_eq_cstr(version, "13")) {
        return send_error(c, 403, "bad_request", true);
    }
    tg_str_t key;
    if (!tg_http_header_get(req, "Sec-WebSocket-Key", &key)) {
        return send_error(c, 403, "bad_request", true);
    }
    uint8_t raw[32];
    size_t raw_len = 0;
    if (tg_base64_decode(key, raw, sizeof(raw), &raw_len) != TG_OK || raw_len != 16u) {
        return send_error(c, 403, "bad_request", true);
    }
    /* Cookie-сессия проверяется до Origin (протокол, §6.1). */
    if (!request_session_ok(srv, req)) {
        return send_error(c, 403, "unauthorized", true);
    }
    if (srv->have_origin) {
        tg_str_t origin;
        if (!tg_http_header_get(req, "Origin", &origin) ||
            !tg_str_eq_cstr(origin, srv->origin)) {
            return send_error(c, 403, "bad_origin", true);
        }
    }
    char accept[TG_WS_ACCEPT_KEY_LEN + 1u];
    if (tg_ws_accept_key(key, accept) != TG_OK) {
        return send_error(c, 403, "bad_request", true);
    }

    /* Первый User-Agent фиксирует модель/ОС устройства (план, §8). */
    if (srv->auth != NULL) {
        tg_str_t ua;
        if (tg_http_header_get(req, "User-Agent", &ua) && ua.len < 512u) {
            char ua_buf[512];
            memcpy(ua_buf, ua.data, ua.len);
            ua_buf[ua.len] = '\0';
            (void)tg_auth_observe_user_agent(srv->auth, ua_buf);
        }
    }

    c->out_len = 0;
    c->out_off = 0;
    c->file = NULL;
    if (!out_printf(c,
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    "Sec-WebSocket-Accept: %s\r\n\r\n",
                    accept)) {
        conn_mark_closing(c);
        return false;
    }
    c->ws = true;
    c->last_active_ms = tg_now_mono_ms();
    static const char ready[] = "{\"event\":\"ready\",\"data\":{\"protocol_version\":1}}";
    if (!ws_send_frame(c, TG_WS_OP_TEXT, ready, strlen(ready))) {
        conn_mark_closing(c);
        return false;
    }
    return true;
}

static void ws_process(tg_httpd_t *srv, conn_t *c)
{
    while (!c->closing) {
        if (conn_output_pending(c)) {
            return; /* сначала отдадим накопленное */
        }
        tg_ws_frame_t frame;
        const tg_ws_result_t res =
            tg_ws_parse_frame(&frame, (uint8_t *)c->in, c->in_len, TG_HTTPD_WS_MAX_PAYLOAD, true);
        if (res == TG_WS_RESULT_INCOMPLETE) {
            return;
        }
        if (res != TG_WS_RESULT_OK) {
            (void)ws_send_close(c, tg_ws_close_code_for_error(res));
            return;
        }
        c->last_active_ms = tg_now_mono_ms();
        c->ping_misses = 0;
        const size_t consumed = frame.consumed;
        if (frame.opcode == TG_WS_OP_TEXT || frame.opcode == TG_WS_OP_CONTINUATION) {
            ws_handle_text(srv, c, frame.payload, frame.payload_len);
        } else if (frame.opcode == TG_WS_OP_PING) {
            if (!ws_send_frame(c, TG_WS_OP_PONG, frame.payload, frame.payload_len)) {
                conn_mark_closing(c);
            }
        } else if (frame.opcode == TG_WS_OP_PONG) {
            c->ping_misses = 0;
        } else if (frame.opcode == TG_WS_OP_CLOSE) {
            (void)ws_send_close(c, 1000);
        } else {
            (void)ws_send_close(c, 1003);
        }
        memmove(c->in, c->in + consumed, c->in_len - consumed);
        c->in_len -= consumed;
    }
}

/* ------------------------------------------------------------------------- */
/* HTTP                                                                      */
/* ------------------------------------------------------------------------- */

static const tg_vfs_file_t *find_static(tg_httpd_t *srv, tg_str_t path, char *normalized,
                                        size_t normalized_size)
{
    if (path.len == 0 || path.len >= normalized_size) {
        return NULL;
    }
    memcpy(normalized, path.data, path.len);
    normalized[path.len] = '\0';
    if (strcmp(normalized, "/") == 0) {
        (void)tg_strlcpy(normalized, "/index.html", normalized_size);
    } else {
        const size_t len = strlen(normalized);
        if (normalized[len - 1u] == '/') {
            if (len + 10u >= normalized_size) {
                return NULL;
            }
            (void)tg_strlcpy(normalized + len, "index.html", normalized_size - len);
        }
    }
    return tg_vfs_find(srv->vfs, tg_str(normalized));
}

static void serve_static(tg_httpd_t *srv, conn_t *c, const tg_http_request_t *req, bool head)
{
    char path[TG_MAX_PATH_BYTES];
    const tg_vfs_file_t *file = find_static(srv, req->path, path, sizeof(path));
    if (file == NULL) {
        (void)send_error(c, 404, "not_found", !c->keep_alive);
        return;
    }

    const tg_vfs_file_t *served = file;
    const char *encoding = NULL;
    tg_str_t accept;
    if (tg_http_header_get(req, "Accept-Encoding", &accept) && token_in_header(accept, "gzip")) {
        char gz_path[TG_MAX_PATH_BYTES];
        const int n = snprintf(gz_path, sizeof(gz_path), "%s.gz", path);
        if (n > 0 && (size_t)n < sizeof(gz_path)) {
            const tg_vfs_file_t *gz = tg_vfs_find(srv->vfs, tg_str(gz_path));
            if (gz != NULL) {
                served = gz;
                encoding = "gzip";
            }
        }
    }

    char etag[65];
    if (tg_sha256_hex(served->data, served->size, etag) != TG_OK) {
        (void)send_error(c, 500, "internal", true);
        return;
    }
    tg_str_t inm;
    if (tg_http_header_get(req, "If-None-Match", &inm) && inm.len == 66u &&
        inm.data[0] == '"' && inm.data[65] == '"' && memcmp(inm.data + 1u, etag, 64u) == 0) {
        c->file = NULL;
        c->file_len = 0;
        c->file_off = 0;
        (void)write_headers(c, 304, NULL, 0, file->immutable ? "public, max-age=31536000, immutable"
                                                            : "no-cache",
                            etag, NULL);
        return;
    }

    const char *cache = file->immutable ? "public, max-age=31536000, immutable" : "no-cache";
    if (!write_headers(c, 200, served->mime, served->size, cache, etag, encoding)) {
        (void)send_error(c, 500, "internal", true);
        return;
    }
    if (!head) {
        c->file = served->data;
        c->file_len = served->size;
        c->file_off = 0;
    }
}

static bool write_media_headers(conn_t *c, int status, const char *content_type,
                                const char *disposition, uint64_t body_len, bool partial,
                                uint64_t start, uint64_t end, uint64_t total)
{
    c->out_len = 0;
    c->out_off = 0;
    if (!out_printf(c, "HTTP/1.1 %d %s\r\n", status, tg_http_status_reason(status))) {
        return false;
    }
    if (!write_security_headers(c)) {
        return false;
    }
    if (!out_printf(c,
                    "Cache-Control: no-store\r\n"
                    "Accept-Ranges: bytes\r\n"
                    "Content-Type: %s\r\n"
                    "Content-Disposition: %s\r\n"
                    "Content-Length: %llu\r\n"
                    "Connection: %s\r\n",
                    content_type, disposition, (unsigned long long)body_len,
                    c->keep_alive ? "keep-alive" : "close")) {
        return false;
    }
    if (partial && !out_printf(c, "Content-Range: bytes %llu-%llu/%llu\r\n",
                               (unsigned long long)start, (unsigned long long)end,
                               (unsigned long long)total)) {
        return false;
    }
    return out_append(c, "\r\n", 2u);
}

static void send_range_not_satisfiable(conn_t *c, uint64_t total, bool head)
{
    static const char body[] = "{\"error\":\"range_not_satisfiable\"}";
    c->out_len = 0;
    c->out_off = 0;
    if (!out_printf(c, "HTTP/1.1 416 Range Not Satisfiable\r\n") || !write_security_headers(c) ||
        !out_printf(c,
                    "Content-Type: application/json; charset=utf-8\r\n"
                    "Cache-Control: no-store\r\n"
                    "Accept-Ranges: bytes\r\n"
                    "Content-Range: bytes */%llu\r\n"
                    "Connection: %s\r\n"
                    "Content-Length: %zu\r\n\r\n",
                    (unsigned long long)total, c->keep_alive ? "keep-alive" : "close",
                    sizeof(body) - 1u) ||
        (!head && !out_append(c, body, sizeof(body) - 1u))) {
        conn_mark_closing(c);
    }
}

/* Отдаёт файл из кэша TDLib через sendfile(). /media — только whitelist MIME,
 * /download — всегда attachment/octet-stream. */
static void serve_media(tg_httpd_t *srv, conn_t *c, const tg_http_request_t *req,
                        const char *file_id_text, bool download, bool head)
{
    if (!request_session_ok(srv, req)) {
        (void)send_error(c, 403, "unauthorized", !c->keep_alive);
        return;
    }
    if (file_id_text == NULL || file_id_text[0] == '\0' || strchr(file_id_text, '/') != NULL) {
        (void)send_error(c, 404, "not_found", !c->keep_alive);
        return;
    }
    uint64_t file_id = 0;
    if (!tg_parse_u64(tg_str(file_id_text), &file_id)) {
        (void)send_error(c, 404, "not_found", !c->keep_alive);
        return;
    }

    char path[TG_MEDIA_PATH_MAX];
    uint64_t size = 0;
    if (srv->media == NULL ||
        !tg_media_lookup(srv->media, file_id, path, sizeof(path), &size)) {
        (void)send_error(c, 404, "file_not_ready", !c->keep_alive);
        return;
    }
    const char *mime = tg_media_sniff_mime(path);
    if (mime == NULL) {
        mime = "application/octet-stream";
    }
    if (!download && !tg_media_mime_is_inline(mime)) {
        (void)send_error(c, 415, "unsupported_media_type", !c->keep_alive);
        return;
    }

    const int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        (void)send_error(c, 404, "file_not_ready", !c->keep_alive);
        return;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        (void)close(fd);
        (void)send_error(c, 404, "file_not_ready", !c->keep_alive);
        return;
    }
    const uint64_t total = (uint64_t)st.st_size;
    uint64_t start = 0;
    uint64_t end = (total > 0) ? total - 1u : 0;
    bool partial = false;
    tg_str_t range;
    if (tg_http_header_get(req, "Range", &range)) {
        if (range.len >= 128u) {
            (void)close(fd);
            send_range_not_satisfiable(c, total, head);
            return;
        }
        char value[128];
        memcpy(value, range.data, range.len);
        value[range.len] = '\0';
        const tg_media_range_result_t rr = tg_media_parse_range(value, total, &start, &end);
        if (rr == TG_MEDIA_RANGE_INVALID) {
            (void)close(fd);
            send_range_not_satisfiable(c, total, head);
            return;
        }
        partial = (rr == TG_MEDIA_RANGE_OK);
    }

    char disposition[160];
    if (download) {
        (void)snprintf(disposition, sizeof(disposition), "attachment; filename=\"file-%llu%s\"",
                       (unsigned long long)file_id, tg_media_mime_extension(mime));
    } else {
        (void)tg_strlcpy(disposition, "inline", sizeof(disposition));
    }
    const uint64_t body_len = partial ? (end - start + 1u) : total;
    const char *content_type = download ? "application/octet-stream" : mime;
    if (!write_media_headers(c, partial ? 206 : 200, content_type, disposition, body_len, partial,
                             start, end, total)) {
        (void)close(fd);
        conn_mark_closing(c);
        return;
    }
    if (!head && body_len > 0) {
        c->file_fd = fd;
        c->file_send_off = (off_t)start;
        c->file_send_end = (off_t)(end + 1u);
    } else {
        (void)close(fd);
    }
}

static void serve_session(tg_httpd_t *srv, conn_t *c, const tg_http_request_t *req)
{
    char body[1280];
    const char *status = "";
    const char *paid = "";
    const char *grace = "";
    const char *trial = "";
    const char *instance_id = "";
    if (srv->license != NULL) {
        status = srv->license->status;
        paid = srv->license->paid_until;
        grace = srv->license->grace_until;
        trial = srv->license->trial_ends_at;
        instance_id = srv->license->instance_id;
    }
    const bool authenticated = request_session_ok(srv, req);
    const char *tdlib_state = (srv->auth != NULL)
                                  ? tg_auth_state_tdlib_name(tg_auth_state(srv->auth))
                                  : "authorizationStateClosed";
    const char *version = (srv->vfs != NULL) ? tg_vfs_version(srv->vfs) : "";
    const int n = snprintf(
        body, sizeof(body),
        "{\"authenticated\":%s,\"tdlib_state\":\"%s\","
        "\"bundle_version\":\"%s\",\"license\":{\"status\":\"%s\",\"paid_until\":\"%s\","
        "\"grace_until\":\"%s\",\"trial_ends_at\":\"%s\",\"instance_id\":\"%s\"},"
        "\"official_build\":true}",
        authenticated ? "true" : "false", tdlib_state, version, status, paid, grace, trial,
        instance_id);
    if (n < 0 || (size_t)n >= sizeof(body)) {
        (void)send_error(c, 500, "internal", true);
        return;
    }
    (void)send_simple(c, 200, body, false);
}

static void serve_push_vapid(tg_httpd_t *srv, conn_t *c, const tg_http_request_t *req)
{
    if (!request_session_ok(srv, req)) {
        (void)send_error(c, 403, "unauthorized", !c->keep_alive);
        return;
    }
    if (!tg_push_enabled(srv->push)) {
        (void)send_error(c, 404, "push_disabled", !c->keep_alive);
        return;
    }
    char body[192];
    const int n = snprintf(body, sizeof(body), "{\"key\":\"%s\"}",
                           tg_push_public_key(srv->push));
    if (n < 0 || (size_t)n >= sizeof(body)) {
        (void)send_error(c, 500, "internal", true);
        return;
    }
    (void)send_simple(c, 200, body, false);
}

static void handle_push_subscribe(tg_httpd_t *srv, conn_t *c,
                                  const tg_http_request_t *req)
{
    if (!request_session_ok(srv, req)) {
        (void)send_error(c, 403, "unauthorized", !c->keep_alive);
        return;
    }
    if (!tg_push_enabled(srv->push)) {
        (void)send_error(c, 404, "push_disabled", !c->keep_alive);
        return;
    }
    if (req->body.len == 0 || req->body.len > 8192u) {
        (void)send_error(c, 400, "bad_subscription", !c->keep_alive);
        return;
    }
    const tg_status_t st =
        tg_push_add_subscription(srv->push, (const char *)req->body.data, req->body.len);
    if (st != TG_OK) {
        (void)send_error(c, 400, "bad_subscription", !c->keep_alive);
        return;
    }
    (void)send_simple(c, 200, "{\"ok\":true}", false);
}

static void handle_push_unsubscribe(tg_httpd_t *srv, conn_t *c,
                                    const tg_http_request_t *req)
{
    if (!request_session_ok(srv, req)) {
        (void)send_error(c, 403, "unauthorized", !c->keep_alive);
        return;
    }
    char endpoint[TG_PUSH_ENDPOINT_MAX];
    endpoint[0] = '\0';
    tg_json_doc_t doc;
    tg_json_value_t *root = NULL;
    tg_str_t raw;
    if (req->body.len == 0 || req->body.len > 4096u ||
        tg_json_parse(&doc, (const char *)req->body.data, req->body.len, &root) != TG_OK ||
        !tg_json_string(tg_json_get(root, "endpoint"), &raw) ||
        tg_json_decode_string(raw, endpoint, sizeof(endpoint), NULL) != TG_OK) {
        (void)send_error(c, 400, "bad_request", !c->keep_alive);
        return;
    }
    if (tg_push_enabled(srv->push)) {
        (void)tg_push_remove_subscription(srv->push, endpoint);
    }
    (void)send_simple(c, 200, "{\"ok\":true}", false);
}

static void handle_login(tg_httpd_t *srv, conn_t *c, const tg_http_request_t *req)
{
    const uint64_t now = tg_now_mono_ms();
    char client_ip[64];
    request_client_ip(c, req, client_ip, sizeof(client_ip));
    uint32_t retry_after_s = 0;
    if (!login_allowed(srv, client_ip, now, &retry_after_s)) {
        (void)send_login_rate_limited(c, retry_after_s);
        return;
    }
    if (srv->sessions == NULL || srv->password == NULL || !srv->password->configured) {
        (void)send_error(c, 401, "bad_credentials", false);
        return;
    }

    char password[TG_PASSWORD_MAX_LEN + 1u];
    password[0] = '\0';
    bool ok = false;
    if (req->body.len > 0 && req->body.len <= 4096u) {
        tg_json_doc_t doc;
        tg_json_value_t *root = NULL;
        if (tg_json_parse(&doc, (const char *)req->body.data, req->body.len, &root) == TG_OK) {
            tg_str_t raw;
            if (tg_json_string(tg_json_get(root, "password"), &raw) &&
                tg_json_decode_string(raw, password, sizeof(password), NULL) == TG_OK) {
                ok = tg_password_check(srv->password, password);
            }
        }
    }
    tg_secure_zero(password, sizeof(password));

    if (!ok) {
        login_record_failure(srv, client_ip, now);
        (void)send_error(c, 401, "bad_credentials", false);
        return;
    }
    login_clear(srv, client_ip, now);

    char token[TG_SESSION_TOKEN_STRLEN];
    if (tg_session_create(srv->sessions, now, token, sizeof(token)) != TG_OK) {
        (void)send_error(c, 500, "internal", true);
        return;
    }
    const bool sent = send_login_ok(c, token);
    tg_secure_zero(token, sizeof(token));
    if (!sent) {
        conn_mark_closing(c);
    }
}

static void serve_billing_history(tg_httpd_t *srv, conn_t *c, const tg_http_request_t *req)
{
    if (!request_session_ok(srv, req)) {
        (void)send_error(c, 403, "unauthorized", !c->keep_alive);
        return;
    }
    if (srv->billing_history == NULL) {
        (void)send_error(c, 501, "billing_not_configured", !c->keep_alive);
        return;
    }
    char payload[8192];
    size_t len = 0;
    const tg_status_t st =
        srv->billing_history(srv->billing_history_user, payload, sizeof(payload), &len);
    if (st == TG_OK && len > 0 && len + 1u < sizeof(payload)) {
        payload[len] = '\0';
        (void)send_simple(c, 200, payload, !c->keep_alive);
        return;
    }
    if (st == TG_ERR_AUTH || st == TG_ERR_NOTFOUND) {
        (void)send_error(c, 403, "license_unavailable", !c->keep_alive);
        return;
    }
    if (st == TG_ERR_AGAIN) {
        (void)send_error(c, 503, "license_busy", !c->keep_alive);
        return;
    }
    (void)send_error(c, 503, "license_unavailable", !c->keep_alive);
}

static void handle_request(tg_httpd_t *srv, conn_t *c, const tg_http_request_t *req)
{
    char path[TG_MAX_PATH_BYTES];
    if (req->path.len == 0 || req->path.len >= sizeof(path)) {
        (void)send_error(c, 400, "bad_request", true);
        return;
    }
    memcpy(path, req->path.data, req->path.len);
    path[req->path.len] = '\0';
    if (!tg_path_is_safe(tg_str(path))) {
        (void)send_error(c, 400, "bad_request", true);
        return;
    }

    const bool get = (req->method == TG_HTTP_METHOD_GET || req->method == TG_HTTP_METHOD_HEAD);
    const bool head = (req->method == TG_HTTP_METHOD_HEAD);

    if (get && strcmp(path, "/healthz") == 0) {
        (void)send_simple(c, 200, "{\"ok\":true,\"version\":\"0.1.0\"}", false);
        return;
    }
    if (get && strcmp(path, "/api/session") == 0) {
        serve_session(srv, c, req);
        return;
    }
    if (get && strcmp(path, "/api/billing/history") == 0) {
        serve_billing_history(srv, c, req);
        return;
    }
    if (get && strcmp(path, "/api/push/vapid") == 0) {
        serve_push_vapid(srv, c, req);
        return;
    }
    if (req->method == TG_HTTP_METHOD_POST && strcmp(path, "/api/push/subscribe") == 0) {
        handle_push_subscribe(srv, c, req);
        return;
    }
    if (req->method == TG_HTTP_METHOD_POST && strcmp(path, "/api/push/unsubscribe") == 0) {
        handle_push_unsubscribe(srv, c, req);
        return;
    }
    if (get && strncmp(path, "/media/", 7u) == 0) {
        serve_media(srv, c, req, path + 7, false, head);
        return;
    }
    if (get && strncmp(path, "/download/", 10u) == 0) {
        serve_media(srv, c, req, path + 10, true, head);
        return;
    }
    if (req->method == TG_HTTP_METHOD_POST && strcmp(path, "/api/login") == 0) {
        handle_login(srv, c, req);
        return;
    }
    if (req->method == TG_HTTP_METHOD_POST && strcmp(path, "/api/logout") == 0) {
        if (srv->sessions != NULL) {
            char sid[TG_SESSION_TOKEN_STRLEN];
            if (cookie_get(req, "sid", sid, sizeof(sid))) {
                (void)tg_session_revoke(srv->sessions, sid);
            }
            tg_secure_zero(sid, sizeof(sid));
        }
        c->out_len = 0;
        c->out_off = 0;
        c->file = NULL;
        if (!out_printf(c, "HTTP/1.1 204 No Content\r\n") || !write_security_headers(c) ||
            !out_printf(c,
                        "Set-Cookie: sid=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0\r\n"
                        "Cache-Control: no-store\r\n"
                        "Connection: %s\r\n"
                        "Content-Length: 0\r\n\r\n",
                        c->keep_alive ? "keep-alive" : "close")) {
            conn_mark_closing(c);
        }
        return;
    }
    if (get && strcmp(path, "/ws") == 0) {
        if (tg_http_request_is_websocket_upgrade(req)) {
            (void)ws_handshake(srv, c, req);
        } else {
            (void)send_error(c, 400, "bad_request", true);
        }
        return;
    }
    if (get) {
        serve_static(srv, c, req, head);
        return;
    }
    (void)send_error(c, 404, "not_found", !c->keep_alive);
}

static bool find_header_end(const char *buf, size_t len, size_t *out)
{
    for (size_t i = 0; i + 3u < len; i++) {
        if (buf[i] == '\r' && buf[i + 1u] == '\n' && buf[i + 2u] == '\r' && buf[i + 3u] == '\n') {
            *out = i + 4u;
            return true;
        }
    }
    return false;
}

static void http_process(tg_httpd_t *srv, conn_t *c)
{
    while (!c->closing && !c->ws) {
        if (conn_output_pending(c)) {
            return;
        }
        size_t header_len = 0;
        if (!find_header_end(c->in, c->in_len, &header_len)) {
            if (c->in_len >= TG_HTTPD_HEADER_MAX) {
                (void)send_error(c, 400, "bad_request", true);
            }
            return;
        }
        tg_http_request_t req;
        memset(&req, 0, sizeof(req));
        size_t consumed = 0;
        const tg_http_parse_result_t parsed =
            tg_http_parse_request(&req, c->in, header_len, &consumed);
        if (parsed == TG_HTTP_PARSE_ERROR) {
            (void)send_error(c, 400, "bad_request", true);
            return;
        }
        if (parsed != TG_HTTP_PARSE_DONE) {
            return;
        }
        if (req.content_length > sizeof(c->in) - consumed) {
            (void)send_error(c, 413, "too_large", true);
            return;
        }
        const size_t need = consumed + (size_t)req.content_length;
        if (c->in_len < need) {
            return; /* ждём тело */
        }
        req.body = tg_str_n(c->in + consumed, (size_t)req.content_length);
        c->keep_alive = req.keep_alive;
        handle_request(srv, c, &req);

        memmove(c->in, c->in + need, c->in_len - need);
        c->in_len -= need;
        if (c->closing) {
            return;
        }
        if (c->ws) {
            ws_process(srv, c);
            return;
        }
        if (!c->keep_alive) {
            conn_mark_closing(c);
            return;
        }
    }
}

/* ------------------------------------------------------------------------- */
/* epoll                                                                     */
/* ------------------------------------------------------------------------- */

static void conn_read(tg_httpd_t *srv, conn_t *c)
{
    for (;;) {
        if (c->in_len >= sizeof(c->in)) {
            (void)send_error(c, 413, "too_large", true);
            return;
        }
        const ssize_t n = recv(c->fd, c->in + c->in_len, sizeof(c->in) - c->in_len, 0);
        if (n > 0) {
            c->in_len += (size_t)n;
            c->last_active_ms = tg_now_mono_ms();
            break;
        }
        if (n == 0) {
            conn_mark_closing(c);
            return;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            break;
        }
        conn_mark_closing(c);
        return;
    }
    if (c->ws) {
        ws_process(srv, c);
    } else {
        http_process(srv, c);
    }
}

static void accept_conns(tg_httpd_t *srv)
{
    for (;;) {
        struct sockaddr_in addr;
        socklen_t addr_len = sizeof(addr);
        const int fd = accept4(srv->listen_fd, (struct sockaddr *)&addr, &addr_len,
                               SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            return;
        }
        size_t slot = TG_HTTPD_MAX_CONN;
        for (size_t i = 0; i < TG_HTTPD_MAX_CONN; i++) {
            if (srv->conns[i] == NULL) {
                slot = i;
                break;
            }
        }
        if (slot == TG_HTTPD_MAX_CONN) {
            (void)close(fd);
            continue;
        }
        conn_t *c = calloc(1, sizeof(*c));
        if (c == NULL) {
            (void)close(fd);
            continue;
        }
        c->fd = fd;
        c->file_fd = -1;
        c->keep_alive = true;
        c->last_active_ms = tg_now_mono_ms();
        (void)inet_ntop(AF_INET, &addr.sin_addr, c->peer_ip, sizeof(c->peer_ip));
        const int one = 1;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.events = EPOLLIN | EPOLLRDHUP;
        ev.data.ptr = c;
        if (epoll_ctl(srv->epfd, EPOLL_CTL_ADD, fd, &ev) != 0) {
            (void)close(fd);
            free(c);
            continue;
        }
        srv->conns[slot] = c;
    }
}

static void refresh_epoll(tg_httpd_t *srv, conn_t *c)
{
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN | EPOLLRDHUP;
    if (conn_output_pending(c)) {
        ev.events |= EPOLLOUT;
    }
    ev.data.ptr = c;
    (void)epoll_ctl(srv->epfd, EPOLL_CTL_MOD, c->fd, &ev);
}

/* Отправляет готовый кадр одному соединению. */
static void ws_send_to(tg_httpd_t *srv, conn_t *c, const char *data, size_t len)
{
    if (c == NULL || !c->ws || c->closing) {
        return;
    }
    if (!ws_send_frame(c, TG_WS_OP_TEXT, data, len)) {
        conn_mark_closing(c);
    }
    if (!conn_flush(srv, c)) {
        conn_close(srv, c);
        return;
    }
    if (c->closing && !conn_output_pending(c)) {
        conn_close(srv, c);
        return;
    }
    refresh_epoll(srv, c);
}

static bool ws_any_active(const tg_httpd_t *srv)
{
    for (size_t i = 0; i < TG_HTTPD_MAX_CONN; i++) {
        const conn_t *c = srv->conns[i];
        if (c != NULL && c->ws && !c->closing) {
            return true;
        }
    }
    return false;
}

/* Рассылает событие всем активным WS-соединениям. */
static void ws_broadcast(tg_httpd_t *srv, const char *data, size_t len)
{
    for (size_t i = 0; i < TG_HTTPD_MAX_CONN; i++) {
        conn_t *c = srv->conns[i];
        if (c == NULL || !c->ws || c->closing) {
            continue;
        }
        ws_send_to(srv, c, data, len);
    }
}

static void tdlib_dispatch(tg_httpd_t *srv)
{
    if (srv->tdlib == NULL || srv->router == NULL) {
        return;
    }
    char *message = NULL;
    size_t message_len = 0;
    while (tg_tdlib_poll(srv->tdlib, &message, &message_len)) {
        /* updateFile / file: обновляем реестр для /media и /download. */
        (void)tg_media_apply_update(srv->media, message, message_len);
        /* Push только когда PWA не открыта: при активном WS уведомление не нужно. */
        if (!ws_any_active(srv)) {
            tg_push_on_message(srv->push, message, message_len);
        }

        /* Авторизация: updateAuthorizationState превращается в authState,
         * а waitTdlibParameters требует автоматического setTdlibParameters. */
        if (srv->auth != NULL) {
            char params[4096];
            size_t params_len = 0;
            const tg_auth_update_t update = tg_auth_apply_update(
                srv->auth, message, message_len, params, sizeof(params), &params_len);
            if (update == TG_AUTH_UPDATE_PARAMETERS) {
                if (tg_tdlib_submit(srv->tdlib, params, params_len) != TG_OK) {
                    TG_LOG_WARN("tdlib: setTdlibParameters не отправлен");
                }
            }
            if (update != TG_AUTH_UPDATE_NONE) {
                char auth_event[TG_HTTPD_WS_MAX_PAYLOAD + 1024u];
                static const char prefix[] = "{\"event\":\"authState\",\"data\":";
                const size_t prefix_len = sizeof(prefix) - 1u;
                /* message не NUL-терминирован: собираем событие по длине. */
                if (prefix_len + message_len + 2u <= sizeof(auth_event)) {
                    memcpy(auth_event, prefix, prefix_len);
                    memcpy(auth_event + prefix_len, message, message_len);
                    auth_event[prefix_len + message_len] = '}';
                    ws_broadcast(srv, auth_event, prefix_len + message_len + 1u);
                }
                free(message);
                message = NULL;
                message_len = 0;
                continue;
            }
        }

        char wrapped[TG_HTTPD_WS_MAX_PAYLOAD + 1024u];
        size_t wrapped_len = 0;
        const tg_status_t st =
            tg_tdlib_router_wrap(message, message_len, wrapped, sizeof(wrapped), &wrapped_len);
        if (st == TG_OK) {
            /* Служебный ok от setTdlibParameters клиенту не нужен. */
            static const char ok_event[] = "{\"event\":\"ok\"";
            if (wrapped_len >= sizeof(ok_event) - 1u &&
                memcmp(wrapped, ok_event, sizeof(ok_event) - 1u) == 0) {
                TG_LOG_DEBUG("tdlib: служебный ok");
            } else {
                /* Ответ с @extra — только инициатору; события — всем. */
                uint64_t response_id = 0;
                conn_t *target = NULL;
                if (tg_tdlib_router_response_id(message, message_len, &response_id)) {
                    target = tg_ws_pending_take(srv->pending, response_id, tg_now_mono_ms());
                }
                if (target != NULL) {
                    ws_send_to(srv, target, wrapped, wrapped_len);
                } else {
                    ws_broadcast(srv, wrapped, wrapped_len);
                }
            }
        } else {
            TG_LOG_WARN("tdlib: ответ (%zu байт) не обёрнут: %s", message_len, tg_status_str(st));
        }
        free(message);
        message = NULL;
        message_len = 0;
    }
}

static void timer_tick(tg_httpd_t *srv)
{
    const uint64_t now = tg_now_mono_ms();
    (void)tg_ws_pending_purge(srv->pending, now);
    if (srv->sessions != NULL) {
        tg_session_purge(srv->sessions, now);
    }
    for (size_t i = 0; i < TG_HTTPD_MAX_CONN; i++) {
        conn_t *c = srv->conns[i];
        if (c == NULL) {
            continue;
        }
        if (c->ws) {
            if (c->ping_misses >= 2) {
                conn_close(srv, c);
                continue;
            }
            if (!conn_output_pending(c)) {
                if (!ws_send_frame(c, TG_WS_OP_PING, "", 0)) {
                    conn_close(srv, c);
                    continue;
                }
                c->ping_misses++;
            }
        } else if (now - c->last_active_ms > TG_HTTPD_IDLE_MS) {
            conn_close(srv, c);
        }
    }
    if (srv->tick != NULL && now - srv->last_tick_ms >= TG_HTTPD_TICK_MS) {
        srv->last_tick_ms = now;
        srv->tick(srv->tick_user, now);
    }
}

int tg_httpd_run(tg_httpd_t *srv, volatile sig_atomic_t *stop)
{
    if (srv == NULL) {
        return EXIT_FAILURE;
    }
    struct epoll_event events[64];
    while (stop == NULL || *stop == 0) {
        const int n = epoll_wait(srv->epfd, events, (int)TG_ARRAY_LEN(events), 500);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            TG_LOG_ERROR("epoll_wait: %s", strerror(errno));
            return EXIT_FAILURE;
        }
        for (int i = 0; i < n; i++) {
            void *ptr = events[i].data.ptr;
            if (ptr == NULL) {
                continue;
            }
            if (ptr == &srv->listen_fd) {
                accept_conns(srv);
                continue;
            }
            if (ptr == &srv->timer_fd) {
                tg_timerfd_drain(srv->timer_fd);
                timer_tick(srv);
                continue;
            }
            if (ptr == &srv->tdlib_fd) {
                tdlib_dispatch(srv);
                continue;
            }
            conn_t *c = ptr;
            if ((events[i].events & (EPOLLERR | EPOLLHUP)) != 0) {
                conn_close(srv, c);
                continue;
            }
            if ((events[i].events & EPOLLOUT) != 0) {
                if (!conn_flush(srv, c)) {
                    conn_close(srv, c);
                    continue;
                }
                /* Буферизованные кадры/запросы обрабатываем после отправки. */
                if (!conn_output_pending(c) && !c->closing) {
                    if (c->ws) {
                        ws_process(srv, c);
                    } else {
                        http_process(srv, c);
                    }
                }
            }
            if ((events[i].events & EPOLLIN) != 0) {
                conn_read(srv, c);
                if (!c->closing) {
                    (void)conn_flush(srv, c);
                }
                /* Если ответ ушёл сразу, добираем буферизованные запросы/кадры. */
                if (!c->closing && !conn_output_pending(c)) {
                    if (c->ws) {
                        ws_process(srv, c);
                    } else {
                        http_process(srv, c);
                    }
                }
            }
            if (c->closing && !conn_output_pending(c)) {
                conn_close(srv, c);
                continue;
            }
            refresh_epoll(srv, c);
        }
    }
    return EXIT_SUCCESS;
}

/* ------------------------------------------------------------------------- */
/* Жизненный цикл                                                            */
/* ------------------------------------------------------------------------- */

tg_httpd_t *tg_httpd_create(const tg_httpd_config_t *cfg)
{
    if (cfg == NULL || cfg->vfs == NULL) {
        return NULL;
    }
    tg_httpd_t *srv = calloc(1, sizeof(*srv));
    if (srv == NULL) {
        return NULL;
    }
    srv->pending = tg_ws_pending_create(TG_HTTPD_PENDING_MAX, TG_HTTPD_PENDING_TTL_MS);
    if (srv->pending == NULL) {
        free(srv);
        return NULL;
    }
    srv->vfs = cfg->vfs;
    srv->license = cfg->license;
    srv->tdlib = cfg->tdlib;
    srv->router = cfg->router;
    srv->auth = cfg->auth;
    srv->media = cfg->media;
    srv->push = cfg->push;
    srv->password = cfg->password;
    srv->sessions = cfg->sessions;
    srv->tdlib_fd = -1;
    srv->tick = cfg->tick;
    srv->tick_user = cfg->tick_user;
    srv->billing_history = cfg->billing_history;
    srv->billing_history_user = cfg->billing_history_user;
    if (cfg->origin != NULL && cfg->origin[0] != '\0') {
        (void)tg_strlcpy(srv->origin, cfg->origin, sizeof(srv->origin));
        srv->have_origin = true;
    }

    srv->listen_fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (srv->listen_fd < 0) {
        tg_ws_pending_destroy(srv->pending);
        free(srv);
        return NULL;
    }
    const int one = 1;
    (void)setsockopt(srv->listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(cfg->port);
    const char *host = (cfg->host != NULL) ? cfg->host : "127.0.0.1";
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        (void)close(srv->listen_fd);
        tg_ws_pending_destroy(srv->pending);
        free(srv);
        return NULL;
    }
    if (bind(srv->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(srv->listen_fd, 64) != 0) {
        TG_LOG_ERROR("httpd: bind/listen %s:%u: %s", host, (unsigned)cfg->port, strerror(errno));
        (void)close(srv->listen_fd);
        tg_ws_pending_destroy(srv->pending);
        free(srv);
        return NULL;
    }
    socklen_t addr_len = sizeof(addr);
    if (getsockname(srv->listen_fd, (struct sockaddr *)&addr, &addr_len) == 0) {
        srv->port = ntohs(addr.sin_port);
    }

    srv->epfd = epoll_create1(EPOLL_CLOEXEC);
    srv->timer_fd = tg_timerfd_create();
    if (srv->epfd < 0 || srv->timer_fd < 0) {
        if (srv->epfd >= 0) {
            (void)close(srv->epfd);
        }
        if (srv->timer_fd >= 0) {
            (void)close(srv->timer_fd);
        }
        (void)close(srv->listen_fd);
        tg_ws_pending_destroy(srv->pending);
        free(srv);
        return NULL;
    }
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.ptr = &srv->listen_fd;
    (void)epoll_ctl(srv->epfd, EPOLL_CTL_ADD, srv->listen_fd, &ev);
    ev.data.ptr = &srv->timer_fd;
    (void)epoll_ctl(srv->epfd, EPOLL_CTL_ADD, srv->timer_fd, &ev);
    (void)tg_timerfd_arm_periodic(srv->timer_fd, TG_HTTPD_PING_MS);
    if (cfg->tdlib != NULL) {
        const int tdlib_fd = tg_tdlib_event_fd(cfg->tdlib);
        if (tdlib_fd >= 0) {
            srv->tdlib_fd = tdlib_fd;
            ev.events = EPOLLIN;
            ev.data.ptr = &srv->tdlib_fd;
            if (epoll_ctl(srv->epfd, EPOLL_CTL_ADD, tdlib_fd, &ev) != 0) {
                TG_LOG_WARN("httpd: не удалось добавить eventfd TDLib в epoll: %s",
                            strerror(errno));
                srv->tdlib_fd = -1;
            }
        }
    }
    srv->last_tick_ms = tg_now_mono_ms();
    return srv;
}

uint16_t tg_httpd_port(const tg_httpd_t *srv)
{
    return (srv != NULL) ? srv->port : 0;
}

void tg_httpd_destroy(tg_httpd_t *srv)
{
    if (srv == NULL) {
        return;
    }
    for (size_t i = 0; i < TG_HTTPD_MAX_CONN; i++) {
        if (srv->conns[i] != NULL) {
            conn_close(srv, srv->conns[i]);
        }
    }
    (void)close(srv->listen_fd);
    (void)close(srv->timer_fd);
    (void)close(srv->epfd);
    tg_ws_pending_destroy(srv->pending);
    free(srv);
}

/* ------------------------------------------------------------------------- */
/* Загрузка VFS из каталога                                                  */
/* ------------------------------------------------------------------------- */

static tg_status_t load_dir(tg_vfs_t *vfs, const char *root, const char *rel, size_t *total,
                            unsigned depth)
{
    if (depth > TG_HTTPD_DIR_MAX_DEPTH) {
        return TG_ERR_STATE;
    }
    DIR *dir = opendir(root);
    if (dir == NULL) {
        return TG_ERR_IO;
    }
    tg_status_t st = TG_OK;
    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        char full[TG_MAX_PATH_BYTES];
        char rel_path[TG_MAX_PATH_BYTES];
        const int fn = snprintf(full, sizeof(full), "%s/%s", root, ent->d_name);
        const int rn = snprintf(rel_path, sizeof(rel_path), "%s/%s", rel, ent->d_name);
        if (fn < 0 || (size_t)fn >= sizeof(full) || rn < 0 || (size_t)rn >= sizeof(rel_path)) {
            st = TG_ERR_TOOBIG;
            break;
        }
        struct stat sb;
        if (lstat(full, &sb) != 0) {
            continue;
        }
        if (S_ISDIR(sb.st_mode)) {
            st = load_dir(vfs, full, rel_path, total, depth + 1u);
            if (st != TG_OK) {
                break;
            }
            continue;
        }
        if (!S_ISREG(sb.st_mode) || sb.st_size < 0) {
            continue; /* symlink, fifo и прочее не грузим */
        }
        const size_t size = (size_t)sb.st_size;
        if (size > TG_HTTPD_FILE_MAX || *total + size > TG_HTTPD_TOTAL_MAX) {
            st = TG_ERR_TOOBIG;
            break;
        }
        FILE *f = fopen(full, "rb");
        if (f == NULL) {
            st = TG_ERR_IO;
            break;
        }
        uint8_t *data = malloc(size == 0 ? 1u : size);
        if (data == NULL) {
            (void)fclose(f);
            st = TG_ERR_NOMEM;
            break;
        }
        const size_t got = fread(data, 1, size, f);
        const int extra = fgetc(f);
        (void)fclose(f);
        if (got != size || extra != EOF) {
            free(data);
            st = TG_ERR_IO;
            break;
        }
        const bool immutable = path_is_immutable(rel_path);
        st = tg_vfs_add_file_owned(vfs, rel_path, data, size, mime_for_path(rel_path), immutable);
        if (st != TG_OK) {
            break;
        }
        *total += size;
    }
    (void)closedir(dir);
    return st;
}

tg_status_t tg_vfs_load_dir(const char *root, tg_vfs_t **out)
{
    if (root == NULL || out == NULL) {
        return TG_ERR_INVAL;
    }
    tg_vfs_t *vfs = tg_vfs_create("local");
    if (vfs == NULL) {
        return TG_ERR_NOMEM;
    }
    size_t total = 0;
    const tg_status_t st = load_dir(vfs, root, "", &total, 0);
    if (st != TG_OK) {
        tg_vfs_release(vfs);
        return st;
    }
    *out = vfs;
    return TG_OK;
}

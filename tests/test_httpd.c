/* SPDX-License-Identifier: AGPL-3.0-only */
#include <arpa/inet.h>
#include <errno.h>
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
#include "tgpwa/vfs.h"
#include "tgpwa/ws.h"

static int g_failures;

#define CHECK(cond)                                                                     \
    do {                                                                                \
        if (!(cond)) {                                                                  \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
            g_failures++;                                                               \
        }                                                                               \
    } while (0)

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

/* Отправляет запрос и читает ответ до закрытия/таймаута. */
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

static void write_file(const char *path, const void *data, size_t len)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL) {
        return;
    }
    (void)fwrite(data, 1, len, f);
    (void)fclose(f);
}

static size_t ws_client_frame(uint8_t *out, uint8_t opcode, const uint8_t *payload, size_t len)
{
    const uint8_t mask[4] = { 0x11, 0x22, 0x33, 0x44 };
    out[0] = (uint8_t)(0x80u | opcode);
    out[1] = (uint8_t)(0x80u | (uint8_t)len);
    memcpy(out + 2, mask, sizeof(mask));
    for (size_t i = 0; i < len; i++) {
        out[6 + i] = payload[i] ^ mask[i % 4u];
    }
    return 6u + len;
}

static bool extract_cookie(const char *resp, const char *name, char *out, size_t out_size)
{
    char needle[64];
    const int n = snprintf(needle, sizeof(needle), "Set-Cookie: %s=", name);
    if (n < 0 || (size_t)n >= sizeof(needle)) {
        return false;
    }
    const char *p = strstr(resp, needle);
    if (p == NULL) {
        return false;
    }
    p += (size_t)n;
    const char *end = strchr(p, ';');
    if (end == NULL) {
        end = p + strlen(p);
    }
    const size_t len = (size_t)(end - p);
    if (len == 0 || len >= out_size) {
        return false;
    }
    memcpy(out, p, len);
    out[len] = '\0';
    return true;
}

static bool extract_etag(const char *resp, char out[65])
{
    const char *p = strstr(resp, "ETag: \"");
    if (p == NULL) {
        return false;
    }
    p += 7;
    if (strlen(p) < 65u) {
        return false;
    }
    memcpy(out, p, 64);
    out[64] = '\0';
    return true;
}

/* Mock-бэкенд TDLib: запоминает отправленный запрос и отдаёт заготовленный
 * ответ, чтобы проверить связку WS → router → worker → WS без libtdjson. */
typedef struct {
    pthread_mutex_t lock;
    char request[512];
    bool has_request;
    char response[512];
    bool has_response;
} mock_tdlib_t;

static void mock_tdlib_init(mock_tdlib_t *mock)
{
    memset(mock, 0, sizeof(*mock));
    (void)pthread_mutex_init(&mock->lock, NULL);
}

static void mock_tdlib_destroy(mock_tdlib_t *mock)
{
    pthread_mutex_destroy(&mock->lock);
}

static void mock_tdlib_send(void *user, const char *json)
{
    mock_tdlib_t *mock = user;
    pthread_mutex_lock(&mock->lock);
    (void)snprintf(mock->request, sizeof(mock->request), "%s", json);
    mock->has_request = true;
    pthread_mutex_unlock(&mock->lock);
}

static const char *mock_tdlib_receive(void *user, double timeout_sec)
{
    (void)timeout_sec;
    mock_tdlib_t *mock = user;
    static _Thread_local char buffer[512];
    const char *result = NULL;
    pthread_mutex_lock(&mock->lock);
    if (mock->has_response) {
        (void)snprintf(buffer, sizeof(buffer), "%s", mock->response);
        mock->has_response = false;
        result = buffer;
    }
    pthread_mutex_unlock(&mock->lock);
    return result;
}

static void mock_tdlib_push_response(mock_tdlib_t *mock, const char *json)
{
    pthread_mutex_lock(&mock->lock);
    (void)snprintf(mock->response, sizeof(mock->response), "%s", json);
    mock->has_response = true;
    pthread_mutex_unlock(&mock->lock);
}

static bool mock_tdlib_wait_request(mock_tdlib_t *mock)
{
    for (int i = 0; i < 200; i++) {
        pthread_mutex_lock(&mock->lock);
        const bool has = mock->has_request;
        pthread_mutex_unlock(&mock->lock);
        if (has) {
            return true;
        }
        (void)usleep(10000);
    }
    return false;
}

static tg_status_t mock_billing_history(void *user, char *out, size_t out_size, size_t *out_len)
{
    (void)user;
    static const char json[] =
        "{\"payments\":[{\"payment_id\":\"pay-1\",\"amount\":1000,\"currency\":\"EUR\","
        "\"months\":1,\"status\":\"paid\",\"created_at\":\"2026-01-01T00:00:00Z\","
        "\"paid_at\":\"2026-01-01T00:00:01Z\"}]}";
    if (sizeof(json) > out_size) {
        return TG_ERR_TOOBIG;
    }
    memcpy(out, json, sizeof(json));
    *out_len = sizeof(json) - 1u;
    return TG_OK;
}

int main(void)
{
    char dir[] = "/tmp/tgpwa-httpd-test-XXXXXX";
    if (mkdtemp(dir) == NULL) {
        (void)fprintf(stderr, "test_httpd: mkdtemp failed\n");
        return 1;
    }
    char path[512];
    (void)snprintf(path, sizeof(path), "%s/assets", dir);
    (void)mkdir(path, 0755);

    const char index_html[] = "<!doctype html><title>TGPWA</title><div id=app></div>";
    (void)snprintf(path, sizeof(path), "%s/index.html", dir);
    write_file(path, index_html, strlen(index_html));
    const char app_js[] = "console.log('tgpwa');";
    (void)snprintf(path, sizeof(path), "%s/assets/app.9f2c3d4e.js", dir);
    write_file(path, app_js, strlen(app_js));
    (void)snprintf(path, sizeof(path), "%s/assets/app.9f2c3d4e.js.gz", dir);
    write_file(path, "GZDATA", 6);
    /* Нехэшированное имя: не должно получать immutable. */
    (void)snprintf(path, sizeof(path), "%s/assets/plain.js", dir);
    write_file(path, app_js, strlen(app_js));

    tg_vfs_t *vfs = NULL;
    CHECK(tg_vfs_load_dir(dir, &vfs) == TG_OK);
    CHECK(vfs != NULL);
    if (vfs == NULL) {
        return 1;
    }
    CHECK(tg_vfs_file_count(vfs) == 4);

    tg_password_t password;
    memset(&password, 0, sizeof(password));
    CHECK(tg_password_from_plaintext(&password, "test-password-123") == TG_OK);
    tg_session_store_t *sessions = tg_session_store_create(8, 0);
    CHECK(sessions != NULL);

    mock_tdlib_t mock;
    mock_tdlib_init(&mock);
    tg_tdlib_backend_t backend = { .user = &mock,
                                   .send = mock_tdlib_send,
                                   .receive = mock_tdlib_receive };
    tg_tdlib_worker_opts_t worker_opts;
    memset(&worker_opts, 0, sizeof(worker_opts));
    tg_tdlib_worker_t *tdlib = tg_tdlib_worker_create(&backend, &worker_opts);
    tg_tdlib_router_t *router = tg_tdlib_router_create(false);
    tg_auth_t *auth = tg_auth_create(NULL, false);
    CHECK(tdlib != NULL);
    CHECK(router != NULL);
    CHECK(auth != NULL);

    tg_httpd_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.host = "127.0.0.1";
    cfg.port = 0;
    cfg.vfs = vfs;
    cfg.origin = "https://example.test";
    cfg.tdlib = tdlib;
    cfg.router = router;
    cfg.auth = auth;
    cfg.password = &password;
    cfg.sessions = sessions;
    cfg.billing_history = mock_billing_history;
    tg_httpd_t *srv = tg_httpd_create(&cfg);
    CHECK(srv != NULL);
    if (srv == NULL) {
        tg_session_store_destroy(sessions);
        tg_password_clear(&password);
        tg_auth_destroy(auth);
        tg_tdlib_worker_destroy(tdlib);
        tg_tdlib_router_destroy(router);
        mock_tdlib_destroy(&mock);
        tg_vfs_release(vfs);
        return 1;
    }
    const uint16_t port = tg_httpd_port(srv);
    CHECK(port != 0);

    server_arg_t arg;
    arg.srv = srv;
    arg.stop = 0;
    pthread_t thread;
    CHECK(pthread_create(&thread, NULL, server_thread, &arg) == 0);
    (void)usleep(50000);

    char resp[8192];

    /* 1. Главная страница из VFS. */
    CHECK(request(port,
                  "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", resp, sizeof(resp)) >
          0);
    CHECK(strstr(resp, "HTTP/1.1 200") != NULL);
    CHECK(strstr(resp, "TGPWA") != NULL);
    CHECK(strstr(resp, "X-Content-Type-Options: nosniff") != NULL);
    CHECK(strstr(resp, "Content-Security-Policy: default-src 'self'") != NULL);
    CHECK(strstr(resp, "Cache-Control: no-cache") != NULL);
    char etag[65];
    CHECK(extract_etag(resp, etag));

    /* 2. If-None-Match → 304. */
    char req[512];
    (void)snprintf(req, sizeof(req),
                   "GET / HTTP/1.1\r\nHost: x\r\nIf-None-Match: \"%s\"\r\n"
                   "Connection: close\r\n\r\n",
                   etag);
    CHECK(request(port, req, resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "HTTP/1.1 304") != NULL);
    CHECK(strstr(resp, "TGPWA") == NULL);

    /* 3. Хэшированный ассет immutable + gzip-вариант. */
    CHECK(request(port,
                  "GET /assets/app.9f2c3d4e.js HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
                  resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "HTTP/1.1 200") != NULL);
    CHECK(strstr(resp, "Cache-Control: public, max-age=31536000, immutable") != NULL);
    CHECK(strstr(resp, "Content-Type: text/javascript") != NULL);
    CHECK(strstr(resp, "console.log") != NULL);

    CHECK(request(port,
                  "GET /assets/app.9f2c3d4e.js HTTP/1.1\r\nHost: x\r\n"
                  "Accept-Encoding: gzip\r\nConnection: close\r\n\r\n",
                  resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "Content-Encoding: gzip") != NULL);
    CHECK(strstr(resp, "Vary: Accept-Encoding") != NULL);
    CHECK(strstr(resp, "GZDATA") != NULL);

    /* 3b. Нехэшированный ассет перепроверяется по ETag, а не кэшируется на год. */
    CHECK(request(port,
                  "GET /assets/plain.js HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", resp,
                  sizeof(resp)) > 0);
    CHECK(strstr(resp, "HTTP/1.1 200") != NULL);
    CHECK(strstr(resp, "Cache-Control: no-cache") != NULL);
    CHECK(strstr(resp, "ETag: \"") != NULL);

    /* 4. 404 и 400. */
    CHECK(request(port, "GET /missing HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", resp,
                  sizeof(resp)) > 0);
    CHECK(strstr(resp, "HTTP/1.1 404") != NULL);
    CHECK(request(port, "GET /../etc/passwd HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
                  resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "HTTP/1.1 400") != NULL);

    /* 5. healthz и session. */
    CHECK(request(port, "GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", resp,
                  sizeof(resp)) > 0);
    CHECK(strstr(resp, "HTTP/1.1 200") != NULL);
    CHECK(strstr(resp, "\"ok\":true") != NULL);
    CHECK(request(port, "GET /api/session HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", resp,
                  sizeof(resp)) > 0);
    CHECK(strstr(resp, "\"authenticated\":false") != NULL);
    CHECK(strstr(resp, "\"bundle_version\":\"local\"") != NULL);

    /* 6. login: неверный пароль → 401, верный → 204 + Set-Cookie. */
    CHECK(request(port,
                  "POST /api/login HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n"
                  "Connection: close\r\n\r\n{}",
                  resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "HTTP/1.1 401") != NULL);
    CHECK(strstr(resp, "bad_credentials") != NULL);

    const char wrong_body[] = "{\"password\":\"wrong-password\"}";
    char login_req[256];
    (void)snprintf(login_req, sizeof(login_req),
                   "POST /api/login HTTP/1.1\r\nHost: x\r\nContent-Length: %zu\r\n"
                   "Connection: close\r\n\r\n%s",
                   sizeof(wrong_body) - 1u, wrong_body);
    CHECK(request(port, login_req, resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "HTTP/1.1 401") != NULL);

    const char right_body[] = "{\"password\":\"test-password-123\"}";
    (void)snprintf(login_req, sizeof(login_req),
                   "POST /api/login HTTP/1.1\r\nHost: x\r\nContent-Length: %zu\r\n"
                   "Connection: close\r\n\r\n%s",
                   sizeof(right_body) - 1u, right_body);
    CHECK(request(port, login_req, resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "HTTP/1.1 204") != NULL);
    char sid[TG_SESSION_TOKEN_STRLEN];
    CHECK(extract_cookie(resp, "sid", sid, sizeof(sid)));
    CHECK(strlen(sid) == TG_SESSION_TOKEN_CHARS);

    /* С валидной cookie /api/session авторизован. */
    char cookie_header[96];
    (void)snprintf(cookie_header, sizeof(cookie_header), "Cookie: sid=%s\r\n", sid);
    char session_req[256];
    (void)snprintf(session_req, sizeof(session_req),
                   "GET /api/session HTTP/1.1\r\nHost: x\r\n%sConnection: close\r\n\r\n",
                   cookie_header);
    CHECK(request(port, session_req, resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "\"authenticated\":true") != NULL);

    /* История платежей: без cookie — 403, с cookie — JSON от callback. */
    CHECK(request(port,
                  "GET /api/billing/history HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
                  resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "HTTP/1.1 403") != NULL);
    char history_req[256];
    (void)snprintf(history_req, sizeof(history_req),
                   "GET /api/billing/history HTTP/1.1\r\nHost: x\r\n%sConnection: close\r\n\r\n",
                   cookie_header);
    CHECK(request(port, history_req, resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "HTTP/1.1 200") != NULL);
    CHECK(strstr(resp, "\"payments\":[") != NULL);
    CHECK(strstr(resp, "\"payment_id\":\"pay-1\"") != NULL);

    /* 7. keep-alive: два запроса в одном соединении. */
    CHECK(request(port,
                  "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n"
                  "GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
                  resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "HTTP/1.1 200") != NULL);
    const char *second = strstr(resp, "HTTP/1.1 200");
    CHECK(second != NULL && strstr(second + 1, "HTTP/1.1 200") != NULL);

    /* 8. WebSocket: без cookie → 403, неверный Origin → 403. */
    char ws_req[512];
    (void)snprintf(ws_req, sizeof(ws_req),
                   "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                   "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                   "Origin: https://example.test\r\n\r\n");
    CHECK(request(port, ws_req, resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "HTTP/1.1 403") != NULL);

    (void)snprintf(ws_req, sizeof(ws_req),
                   "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                   "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                   "Cookie: sid=%s\r\nOrigin: https://evil.test\r\n\r\n",
                   sid);
    CHECK(request(port, ws_req, resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "HTTP/1.1 403") != NULL);

    /* 9. WebSocket: рукопожатие, ready, ответ на текст, close. */
    const int fd = connect_port(port);
    CHECK(fd >= 0);
    if (fd >= 0) {
        char hs[512];
        (void)snprintf(hs, sizeof(hs),
                       "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n"
                       "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                       "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                       "Cookie: sid=%s\r\nOrigin: https://example.test\r\n\r\n",
                       sid);
        CHECK(send_all(fd, hs, strlen(hs)));
        char ws_resp[2048];
        size_t total = 0;
        while (total + 1u < sizeof(ws_resp)) {
            const ssize_t n = recv(fd, ws_resp + total, sizeof(ws_resp) - 1u - total, 0);
            if (n <= 0) {
                break;
            }
            total += (size_t)n;
            if (strstr(ws_resp, "\"event\":\"ready\"") != NULL) {
                break;
            }
        }
        ws_resp[total] = '\0';
        CHECK(strstr(ws_resp, "HTTP/1.1 101") != NULL);
        CHECK(strstr(ws_resp, "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") != NULL);
        CHECK(strstr(ws_resp, "\"event\":\"ready\"") != NULL);

        uint8_t frame[256];
        const char msg[] = "{\"id\":1,\"method\":\"getChats\"}";
        const size_t frame_len = ws_client_frame(frame, TG_WS_OP_TEXT, (const uint8_t *)msg,
                                                 strlen(msg));
        CHECK(send_all(fd, frame, frame_len));
        char reply[1024];
        size_t reply_len = 0;
        while (reply_len + 1u < sizeof(reply)) {
            const ssize_t n = recv(fd, reply + reply_len, sizeof(reply) - 1u - reply_len, 0);
            if (n <= 0) {
                break;
            }
            reply_len += (size_t)n;
            if (strstr(reply, "tdlib_not_ready") != NULL) {
                break;
            }
        }
        reply[reply_len] = '\0';
        CHECK(strstr(reply, "tdlib_not_ready") != NULL);
        /* Ошибка до TDLib всё равно адресуется запросу клиента. */
        CHECK(memmem(reply, reply_len, "\"id\":1,\"ok\":false",
                     strlen("\"id\":1,\"ok\":false")) != NULL);

        /* 10. С запущенным воркером запрос уходит в TDLib, ответ возвращается. */
        CHECK(tg_tdlib_worker_start(tdlib) == TG_OK);
        const char ready_state[] =
            "{\"@type\":\"updateAuthorizationState\",\"authorization_state\":"
            "{\"@type\":\"authorizationStateReady\"}}";
        char auth_params[1024];
        size_t auth_params_len = 0;
        CHECK(tg_auth_apply_update(auth, ready_state, strlen(ready_state), auth_params,
                                   sizeof(auth_params), &auth_params_len) ==
              TG_AUTH_UPDATE_STATE);
        const char msg2[] = "{\"id\":2,\"method\":\"getChats\"}";
        const size_t frame_len2 = ws_client_frame(frame, TG_WS_OP_TEXT, (const uint8_t *)msg2,
                                                  strlen(msg2));
        CHECK(send_all(fd, frame, frame_len2));
        CHECK(mock_tdlib_wait_request(&mock));
        pthread_mutex_lock(&mock.lock);
        CHECK(strstr(mock.request, "\"@type\":\"getChats\"") != NULL);
        CHECK(strstr(mock.request, "\"@extra\":\"2\"") != NULL);
        CHECK(strstr(mock.request, "\"method\"") == NULL);
        pthread_mutex_unlock(&mock.lock);

        mock_tdlib_push_response(&mock, "{\"@type\":\"chats\",\"@extra\":\"2\",\"chat_ids\":[1,2]}");
        char reply2[2048];
        size_t reply2_len = 0;
        while (reply2_len + 1u < sizeof(reply2)) {
            const ssize_t n = recv(fd, reply2 + reply2_len, sizeof(reply2) - 1u - reply2_len, 0);
            if (n <= 0) {
                break;
            }
            reply2_len += (size_t)n;
            if (strstr(reply2, "\"id\":2,\"ok\":true") != NULL) {
                break;
            }
        }
        reply2[reply2_len] = '\0';
        CHECK(strstr(reply2, "\"id\":2,\"ok\":true") != NULL);
        CHECK(strstr(reply2, "\"chat_ids\":[1,2]") != NULL);

        /* 11. Метод вне allowlist отклоняется роутером до TDLib. */
        const char msg3[] = "{\"id\":3,\"method\":\"getSupergroupMembers\"}";
        const size_t frame_len3 = ws_client_frame(frame, TG_WS_OP_TEXT, (const uint8_t *)msg3,
                                                  strlen(msg3));
        CHECK(send_all(fd, frame, frame_len3));
        char reply3[1024];
        size_t reply3_len = 0;
        while (reply3_len + 1u < sizeof(reply3)) {
            const ssize_t n = recv(fd, reply3 + reply3_len, sizeof(reply3) - 1u - reply3_len, 0);
            if (n <= 0) {
                break;
            }
            reply3_len += (size_t)n;
            if (strstr(reply3, "method_not_allowed") != NULL) {
                break;
            }
        }
        reply3[reply3_len] = '\0';
        CHECK(strstr(reply3, "\"id\":3,\"ok\":false") != NULL);
        CHECK(strstr(reply3, "method_not_allowed") != NULL);

        /* 12. updateAuthorizationState транслируется как authState. */
        mock_tdlib_push_response(&mock,
                                 "{\"@type\":\"updateAuthorizationState\","
                                 "\"authorization_state\":{\"@type\":\"authorizationStateWaitCode\"}}");
        char auth_reply[2048];
        size_t auth_reply_len = 0;
        while (auth_reply_len + 1u < sizeof(auth_reply)) {
            const ssize_t n = recv(fd, auth_reply + auth_reply_len,
                                   sizeof(auth_reply) - 1u - auth_reply_len, 0);
            if (n <= 0) {
                break;
            }
            auth_reply_len += (size_t)n;
            if (memmem(auth_reply, auth_reply_len, "\"event\":\"authState\"",
                       strlen("\"event\":\"authState\"")) != NULL) {
                break;
            }
        }
        /* Заголовок WS-кадра может содержать NUL (extended length), поэтому
         * ищем подстроки в пределах прочитанного буфера. */
        CHECK(memmem(auth_reply, auth_reply_len, "\"event\":\"authState\"",
                     strlen("\"event\":\"authState\"")) != NULL);
        CHECK(memmem(auth_reply, auth_reply_len, "authorizationStateWaitCode",
                     strlen("authorizationStateWaitCode")) != NULL);
        CHECK(tg_auth_state(auth) == TG_AUTH_STATE_WAIT_CODE);

        /* 13. В состоянии waitCode обычные методы отклоняются с 409. */
        const char msg4[] = "{\"id\":4,\"method\":\"getChats\"}";
        const size_t frame_len4 = ws_client_frame(frame, TG_WS_OP_TEXT, (const uint8_t *)msg4,
                                                  strlen(msg4));
        CHECK(send_all(fd, frame, frame_len4));
        char reply4[1024];
        size_t reply4_len = 0;
        while (reply4_len + 1u < sizeof(reply4)) {
            const ssize_t n = recv(fd, reply4 + reply4_len, sizeof(reply4) - 1u - reply4_len, 0);
            if (n <= 0) {
                break;
            }
            reply4_len += (size_t)n;
            if (strstr(reply4, "invalid_state") != NULL) {
                break;
            }
        }
        reply4[reply4_len] = '\0';
        CHECK(strstr(reply4, "\"id\":4,\"ok\":false") != NULL);
        CHECK(strstr(reply4, "invalid_state") != NULL);

        /* 14. Realtime-событие updateNewMessage доходит до клиента. */
        mock_tdlib_push_response(&mock,
                                 "{\"@type\":\"updateNewMessage\",\"message\":{\"id\":77}}");
        char event_reply[2048];
        size_t event_reply_len = 0;
        while (event_reply_len + 1u < sizeof(event_reply)) {
            const ssize_t n = recv(fd, event_reply + event_reply_len,
                                   sizeof(event_reply) - 1u - event_reply_len, 0);
            if (n <= 0) {
                break;
            }
            event_reply_len += (size_t)n;
            if (memmem(event_reply, event_reply_len, "\"event\":\"updateNewMessage\"",
                       strlen("\"event\":\"updateNewMessage\"")) != NULL) {
                break;
            }
        }
        CHECK(memmem(event_reply, event_reply_len, "\"event\":\"updateNewMessage\"",
                     strlen("\"event\":\"updateNewMessage\"")) != NULL);
        CHECK(memmem(event_reply, event_reply_len, "\"id\":77", strlen("\"id\":77")) != NULL);

        const size_t close_len = ws_client_frame(frame, TG_WS_OP_CLOSE, NULL, 0);
        CHECK(send_all(fd, frame, close_len));
        (void)close(fd);
    }

    /* 15. Логаут отзывает сессию: cookie больше не действует, WS закрыт. */
    char logout_req[256];
    (void)snprintf(logout_req, sizeof(logout_req),
                   "POST /api/logout HTTP/1.1\r\nHost: x\r\nCookie: sid=%s\r\n"
                   "Content-Length: 0\r\nConnection: close\r\n\r\n",
                   sid);
    CHECK(request(port, logout_req, resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "HTTP/1.1 204") != NULL);
    CHECK(strstr(resp, "Max-Age=0") != NULL);
    CHECK(request(port, session_req, resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "\"authenticated\":false") != NULL);
    (void)snprintf(ws_req, sizeof(ws_req),
                   "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                   "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                   "Cookie: sid=%s\r\nOrigin: https://example.test\r\n\r\n",
                   sid);
    CHECK(request(port, ws_req, resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "HTTP/1.1 403") != NULL);

    /* 16. Rate limit: 5 неудач, шестая попытка → 429 + Retry-After. */
    for (int i = 0; i < 5; i++) {
        (void)snprintf(login_req, sizeof(login_req),
                       "POST /api/login HTTP/1.1\r\nHost: x\r\nContent-Length: %zu\r\n"
                       "Connection: close\r\n\r\n%s",
                       sizeof(wrong_body) - 1u, wrong_body);
        CHECK(request(port, login_req, resp, sizeof(resp)) > 0);
        CHECK(strstr(resp, "HTTP/1.1 401") != NULL);
    }
    (void)snprintf(login_req, sizeof(login_req),
                   "POST /api/login HTTP/1.1\r\nHost: x\r\nContent-Length: %zu\r\n"
                   "Connection: close\r\n\r\n%s",
                   sizeof(wrong_body) - 1u, wrong_body);
    CHECK(request(port, login_req, resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "HTTP/1.1 429") != NULL);
    CHECK(strstr(resp, "Retry-After:") != NULL);

    /* Другой клиент (X-Forwarded-For от Caddy) не заблокирован. */
    (void)snprintf(login_req, sizeof(login_req),
                   "POST /api/login HTTP/1.1\r\nHost: x\r\n"
                   "X-Forwarded-For: 203.0.113.9\r\nContent-Length: %zu\r\n"
                   "Connection: close\r\n\r\n%s",
                   sizeof(wrong_body) - 1u, wrong_body);
    CHECK(request(port, login_req, resp, sizeof(resp)) > 0);
    CHECK(strstr(resp, "HTTP/1.1 401") != NULL);

    arg.stop = 1;
    (void)pthread_join(thread, NULL);
    tg_httpd_destroy(srv);
    tg_session_store_destroy(sessions);
    tg_password_clear(&password);
    tg_auth_destroy(auth);
    tg_tdlib_worker_destroy(tdlib);
    tg_tdlib_router_destroy(router);
    mock_tdlib_destroy(&mock);
    tg_vfs_release(vfs);

    (void)snprintf(path, sizeof(path), "%s/assets/app.9f2c3d4e.js.gz", dir);
    (void)unlink(path);
    (void)snprintf(path, sizeof(path), "%s/assets/app.9f2c3d4e.js", dir);
    (void)unlink(path);
    (void)snprintf(path, sizeof(path), "%s/assets/plain.js", dir);
    (void)unlink(path);
    (void)snprintf(path, sizeof(path), "%s/index.html", dir);
    (void)unlink(path);
    (void)snprintf(path, sizeof(path), "%s/assets", dir);
    (void)rmdir(path);
    (void)rmdir(dir);

    if (g_failures != 0) {
        (void)fprintf(stderr, "test_httpd: %d проверок провалено\n", g_failures);
        return 1;
    }
    (void)printf("test_httpd: ok\n");
    return 0;
}

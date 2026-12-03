/* SPDX-License-Identifier: AGPL-3.0-only */
/* Сквозной сценарий Этапа 1 с mock TDLib: авторизация (телефон → код → 2FA →
 * ready), список чатов, история, отправка сообщения и realtime-обновление.
 * Проверяет связку WS → router → worker → mock TDLib → WS и корреляцию id. */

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
#include "tgpwa/vfs.h"
#include "tgpwa/ws.h"

static int g_failures;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            (void)fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                  \
            g_failures++;                                                                          \
        }                                                                                          \
    } while (0)

#define CHECK_CONTAINS(haystack, needle)                                                           \
    do {                                                                                           \
        if (strstr((haystack), (needle)) == NULL) {                                                \
            (void)fprintf(stderr, "FAIL %s:%d: нет «%s» в:\n%s\n", __FILE__, __LINE__, (needle),  \
                          (haystack));                                                             \
            g_failures++;                                                                          \
        }                                                                                          \
    } while (0)

#define MOCK_SLOTS 32
#define MOCK_LEN 1024

typedef struct {
    pthread_mutex_t lock;
    char requests[MOCK_SLOTS][MOCK_LEN];
    size_t request_count;
    char responses[MOCK_SLOTS][MOCK_LEN];
    size_t response_count;
    size_t response_head;
} mock_t;

static void mock_init(mock_t *mock)
{
    memset(mock, 0, sizeof(*mock));
    (void)pthread_mutex_init(&mock->lock, NULL);
}

static void mock_destroy(mock_t *mock)
{
    pthread_mutex_destroy(&mock->lock);
}

static void mock_send(void *user, const char *json)
{
    mock_t *mock = user;
    pthread_mutex_lock(&mock->lock);
    if (mock->request_count < MOCK_SLOTS) {
        (void)snprintf(mock->requests[mock->request_count], MOCK_LEN, "%s", json);
        mock->request_count++;
    }
    pthread_mutex_unlock(&mock->lock);
}

static const char *mock_receive(void *user, double timeout_sec)
{
    (void)timeout_sec;
    mock_t *mock = user;
    static _Thread_local char buffer[MOCK_LEN];
    const char *result = NULL;
    pthread_mutex_lock(&mock->lock);
    if (mock->response_head < mock->response_count) {
        (void)snprintf(buffer, sizeof(buffer), "%s", mock->responses[mock->response_head]);
        mock->response_head++;
        result = buffer;
    }
    pthread_mutex_unlock(&mock->lock);
    return result;
}

static void mock_push(mock_t *mock, const char *json)
{
    pthread_mutex_lock(&mock->lock);
    if (mock->response_count < MOCK_SLOTS) {
        (void)snprintf(mock->responses[mock->response_count], MOCK_LEN, "%s", json);
        mock->response_count++;
    }
    pthread_mutex_unlock(&mock->lock);
}

static bool mock_pop_request(mock_t *mock, char *out, size_t out_size)
{
    bool got = false;
    for (int i = 0; i < 400; i++) {
        pthread_mutex_lock(&mock->lock);
        if (mock->request_count > 0) {
            (void)snprintf(out, out_size, "%s", mock->requests[0]);
            for (size_t j = 1; j < mock->request_count; j++) {
                memcpy(mock->requests[j - 1], mock->requests[j], MOCK_LEN);
            }
            mock->request_count--;
            got = true;
        }
        pthread_mutex_unlock(&mock->lock);
        if (got) {
            return true;
        }
        (void)usleep(5000);
    }
    return false;
}

/* --- WS-клиент ------------------------------------------------------------- */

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
    struct timeval tv = { 5, 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return fd;
}

static bool send_all(int fd, const void *data, size_t len)
{
    const uint8_t *p = data;
    size_t off = 0;
    while (off < len) {
        const ssize_t n = send(fd, p + off, len - off, MSG_NOSIGNAL);
        if (n <= 0) {
            return false;
        }
        off += (size_t)n;
    }
    return true;
}

static bool recv_exact(int fd, void *buf, size_t len)
{
    uint8_t *p = buf;
    size_t off = 0;
    while (off < len) {
        const ssize_t n = recv(fd, p + off, len - off, 0);
        if (n <= 0) {
            return false;
        }
        off += (size_t)n;
    }
    return true;
}

static size_t ws_client_frame(uint8_t *out, uint8_t opcode, const uint8_t *payload, size_t len)
{
    const uint8_t mask[4] = { 0x11, 0x22, 0x33, 0x44 };
    out[0] = (uint8_t)(0x80u | opcode);
    size_t header = 2;
    if (len < 126u) {
        out[1] = (uint8_t)(0x80u | (uint8_t)len);
    } else if (len <= 0xFFFFu) {
        out[1] = (uint8_t)(0x80u | 126u);
        out[2] = (uint8_t)((len >> 8) & 0xffu);
        out[3] = (uint8_t)(len & 0xffu);
        header = 4;
    } else {
        return 0;
    }
    memcpy(out + header, mask, sizeof(mask));
    for (size_t i = 0; i < len; i++) {
        out[header + 4u + i] = payload[i] ^ mask[i % 4u];
    }
    return header + 4u + len;
}

static bool ws_read_message(int fd, char *out, size_t out_size, size_t *out_len)
{
    uint8_t header[2];
    if (!recv_exact(fd, header, 2)) {
        return false;
    }
    const uint8_t opcode = header[0] & 0x0fu;
    uint64_t len = header[1] & 0x7fu;
    if (len == 126) {
        uint8_t ext[2];
        if (!recv_exact(fd, ext, 2)) {
            return false;
        }
        len = ((uint64_t)ext[0] << 8) | ext[1];
    } else if (len == 127) {
        uint8_t ext[8];
        if (!recv_exact(fd, ext, 8)) {
            return false;
        }
        len = 0;
        for (int i = 0; i < 8; i++) {
            len = (len << 8) | ext[i];
        }
    }
    if ((header[1] & 0x80u) != 0) {
        uint8_t mask[4];
        if (!recv_exact(fd, mask, 4)) {
            return false;
        }
    }
    if (len + 1u > out_size) {
        return false;
    }
    if (len > 0 && !recv_exact(fd, out, (size_t)len)) {
        return false;
    }
    out[len] = '\0';
    *out_len = (size_t)len;
    if (opcode == TG_WS_OP_CLOSE) {
        return false;
    }
    return opcode == TG_WS_OP_TEXT;
}

static bool ws_handshake(int fd)
{
    const char request[] =
        "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
        "Origin: https://example.test\r\n\r\n";
    if (!send_all(fd, request, strlen(request))) {
        return false;
    }
    char buffer[2048];
    size_t total = 0;
    while (total + 1u < sizeof(buffer)) {
        const ssize_t n = recv(fd, buffer + total, sizeof(buffer) - 1u - total, 0);
        if (n <= 0) {
            break;
        }
        total += (size_t)n;
        buffer[total] = '\0';
        if (strstr(buffer, "\"event\":\"ready\"") != NULL) {
            return strstr(buffer, "HTTP/1.1 101") != NULL;
        }
    }
    return false;
}

static bool ws_send_text(int fd, const char *json)
{
    uint8_t frame[2048];
    const size_t len = ws_client_frame(frame, TG_WS_OP_TEXT, (const uint8_t *)json, strlen(json));
    return send_all(fd, frame, len);
}

/* --- Сервер ---------------------------------------------------------------- */

typedef struct {
    tg_httpd_t *srv;
    volatile sig_atomic_t stop;
} server_arg_t;

static void *server_thread(void *arg)
{
    server_arg_t *server = arg;
    (void)tg_httpd_run(server->srv, &server->stop);
    return NULL;
}

static void push_auth_state(mock_t *mock, const char *type)
{
    char json[512];
    (void)snprintf(json, sizeof(json),
                   "{\"@type\":\"updateAuthorizationState\",\"authorization_state\":"
                   "{\"@type\":\"%s\"}}",
                   type);
    mock_push(mock, json);
}

int main(void)
{
    char dir[] = "/tmp/tgpwa-integration-XXXXXX";
    if (mkdtemp(dir) == NULL) {
        (void)fprintf(stderr, "test_integration: mkdtemp failed\n");
        return 1;
    }
    char path[512];
    (void)snprintf(path, sizeof(path), "%s/index.html", dir);
    FILE *file = fopen(path, "wb");
    CHECK(file != NULL);
    if (file != NULL) {
        (void)fputs("<!doctype html><title>TGPWA</title>", file);
        (void)fclose(file);
    }

    tg_vfs_t *vfs = NULL;
    CHECK(tg_vfs_load_dir(dir, &vfs) == TG_OK);
    CHECK(vfs != NULL);
    if (vfs == NULL) {
        return 1;
    }

    mock_t mock;
    mock_init(&mock);
    tg_tdlib_backend_t backend = { .user = &mock,
                                   .send = mock_send,
                                   .receive = mock_receive };
    tg_tdlib_worker_opts_t worker_opts;
    memset(&worker_opts, 0, sizeof(worker_opts));
    tg_tdlib_worker_t *worker = tg_tdlib_worker_create(&backend, &worker_opts);
    tg_tdlib_router_t *router = tg_tdlib_router_create(false);
    tg_auth_t *auth = tg_auth_create(NULL, false);
    CHECK(worker != NULL);
    CHECK(router != NULL);
    CHECK(auth != NULL);
    if (worker == NULL || router == NULL || auth == NULL) {
        return 1;
    }
    tg_auth_set_api(auth, 12345, "0123456789abcdef0123456789abcdef");
    CHECK(tg_tdlib_worker_start(worker) == TG_OK);

    tg_httpd_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.host = "127.0.0.1";
    cfg.port = 0;
    cfg.vfs = vfs;
    cfg.origin = "https://example.test";
    cfg.tdlib = worker;
    cfg.router = router;
    cfg.auth = auth;
    tg_httpd_t *srv = tg_httpd_create(&cfg);
    CHECK(srv != NULL);
    if (srv == NULL) {
        return 1;
    }

    server_arg_t server;
    server.srv = srv;
    server.stop = 0;
    pthread_t thread;
    CHECK(pthread_create(&thread, NULL, server_thread, &server) == 0);
    (void)usleep(50000);

    const uint16_t port = tg_httpd_port(srv);
    const int fd = connect_port(port);
    CHECK(fd >= 0);
    if (fd >= 0) {
        CHECK(ws_handshake(fd));
        char message[2048];
        size_t message_len = 0;
        char request[MOCK_LEN];

        /* 1. TDLib просит параметры — сервер отправляет setTdlibParameters. */
        push_auth_state(&mock, "authorizationStateWaitTdlibParameters");
        CHECK(ws_read_message(fd, message, sizeof(message), &message_len));
        CHECK_CONTAINS(message, "\"event\":\"authState\"");
        CHECK_CONTAINS(message, "authorizationStateWaitTdlibParameters");
        CHECK(mock_pop_request(&mock, request, sizeof(request)));
        CHECK_CONTAINS(request, "\"@type\":\"setTdlibParameters\"");
        CHECK_CONTAINS(request, "\"api_id\":12345");
        CHECK(strstr(request, "\"@extra\"") == NULL);

        /* 2. Телефон. */
        push_auth_state(&mock, "authorizationStateWaitPhoneNumber");
        CHECK(ws_read_message(fd, message, sizeof(message), &message_len));
        CHECK_CONTAINS(message, "authorizationStateWaitPhoneNumber");

        CHECK(ws_send_text(fd,
                           "{\"id\":2,\"method\":\"setAuthenticationPhoneNumber\","
                           "\"params\":{\"phone_number\":\"+70000000000\"}}"));
        CHECK(mock_pop_request(&mock, request, sizeof(request)));
        CHECK_CONTAINS(request, "\"@type\":\"setAuthenticationPhoneNumber\"");
        CHECK_CONTAINS(request, "\"@extra\":\"2\"");
        CHECK_CONTAINS(request, "\"phone_number\":\"+70000000000\"");
        CHECK(strstr(request, "\"method\"") == NULL);
        mock_push(&mock, "{\"@type\":\"ok\",\"@extra\":\"2\"}");
        CHECK(ws_read_message(fd, message, sizeof(message), &message_len));
        CHECK_CONTAINS(message, "\"id\":2,\"ok\":true");

        /* 3. Код. */
        push_auth_state(&mock, "authorizationStateWaitCode");
        CHECK(ws_read_message(fd, message, sizeof(message), &message_len));
        CHECK_CONTAINS(message, "authorizationStateWaitCode");
        CHECK(ws_send_text(fd, "{\"id\":3,\"method\":\"checkAuthenticationCode\","
                               "\"params\":{\"code\":\"12345\"}}"));
        CHECK(mock_pop_request(&mock, request, sizeof(request)));
        CHECK_CONTAINS(request, "\"@type\":\"checkAuthenticationCode\"");
        CHECK_CONTAINS(request, "\"code\":\"12345\"");
        mock_push(&mock, "{\"@type\":\"ok\",\"@extra\":\"3\"}");
        CHECK(ws_read_message(fd, message, sizeof(message), &message_len));
        CHECK_CONTAINS(message, "\"id\":3,\"ok\":true");

        /* 4. Пароль 2FA. */
        push_auth_state(&mock, "authorizationStateWaitPassword");
        CHECK(ws_read_message(fd, message, sizeof(message), &message_len));
        CHECK_CONTAINS(message, "authorizationStateWaitPassword");
        CHECK(ws_send_text(fd, "{\"id\":4,\"method\":\"checkAuthenticationPassword\","
                               "\"params\":{\"password\":\"secret\"}}"));
        CHECK(mock_pop_request(&mock, request, sizeof(request)));
        CHECK_CONTAINS(request, "\"@type\":\"checkAuthenticationPassword\"");
        mock_push(&mock, "{\"@type\":\"ok\",\"@extra\":\"4\"}");
        CHECK(ws_read_message(fd, message, sizeof(message), &message_len));
        CHECK_CONTAINS(message, "\"id\":4,\"ok\":true");

        /* 5. Ready → список чатов. */
        push_auth_state(&mock, "authorizationStateReady");
        CHECK(ws_read_message(fd, message, sizeof(message), &message_len));
        CHECK_CONTAINS(message, "authorizationStateReady");

        CHECK(ws_send_text(fd, "{\"id\":5,\"method\":\"getChats\",\"params\":{\"limit\":100}}"));
        CHECK(mock_pop_request(&mock, request, sizeof(request)));
        CHECK_CONTAINS(request, "\"@type\":\"getChats\"");
        CHECK_CONTAINS(request, "\"@extra\":\"5\"");
        mock_push(&mock,
                  "{\"@type\":\"chats\",\"@extra\":\"5\",\"chat_ids\":[100,200]}");
        CHECK(ws_read_message(fd, message, sizeof(message), &message_len));
        CHECK_CONTAINS(message, "\"id\":5,\"ok\":true");
        CHECK_CONTAINS(message, "\"chat_ids\":[100,200]");

        /* 6. Заголовок чата. */
        CHECK(ws_send_text(fd, "{\"id\":6,\"method\":\"getChat\","
                               "\"params\":{\"chat_id\":100}}"));
        CHECK(mock_pop_request(&mock, request, sizeof(request)));
        CHECK_CONTAINS(request, "\"chat_id\":100");
        mock_push(&mock, "{\"@type\":\"chat\",\"@extra\":\"6\",\"id\":100,"
                         "\"title\":\"Test chat\"}");
        CHECK(ws_read_message(fd, message, sizeof(message), &message_len));
        CHECK_CONTAINS(message, "\"id\":6,\"ok\":true");
        CHECK_CONTAINS(message, "Test chat");

        /* 7. История сообщений. */
        CHECK(ws_send_text(fd, "{\"id\":7,\"method\":\"getChatHistory\","
                               "\"params\":{\"chat_id\":100,\"from_message_id\":0,"
                               "\"offset\":0,\"limit\":50}}"));
        CHECK(mock_pop_request(&mock, request, sizeof(request)));
        CHECK_CONTAINS(request, "\"@type\":\"getChatHistory\"");
        mock_push(&mock,
                  "{\"@type\":\"messages\",\"@extra\":\"7\",\"messages\":["
                  "{\"@type\":\"message\",\"id\":1,\"chat_id\":100,\"date\":1700000000,"
                  "\"content\":{\"@type\":\"messageText\",\"text\":{\"@type\":\"formattedText\","
                  "\"text\":\"hello\"}}}]}");
        CHECK(ws_read_message(fd, message, sizeof(message), &message_len));
        CHECK_CONTAINS(message, "\"id\":7,\"ok\":true");
        CHECK_CONTAINS(message, "hello");

        /* 8. Отправка сообщения. */
        CHECK(ws_send_text(fd, "{\"id\":8,\"method\":\"sendMessage\","
                               "\"params\":{\"chat_id\":100,\"input_message_content\":"
                               "{\"@type\":\"inputMessageText\",\"text\":"
                               "{\"@type\":\"formattedText\",\"text\":\"hi\"}}}}"));
        CHECK(mock_pop_request(&mock, request, sizeof(request)));
        CHECK_CONTAINS(request, "\"@type\":\"sendMessage\"");
        CHECK_CONTAINS(request, "\"inputMessageText\"");
        mock_push(&mock,
                  "{\"@type\":\"message\",\"@extra\":\"8\",\"id\":9,\"chat_id\":100,"
                  "\"date\":1700000001,\"is_outgoing\":true,"
                  "\"content\":{\"@type\":\"messageText\",\"text\":{\"@type\":\"formattedText\","
                  "\"text\":\"hi\"}}}");
        CHECK(ws_read_message(fd, message, sizeof(message), &message_len));
        CHECK_CONTAINS(message, "\"id\":8,\"ok\":true");
        CHECK_CONTAINS(message, "\"id\":9");

        /* 9. Realtime: новое сообщение приходит событием. */
        mock_push(&mock,
                  "{\"@type\":\"updateNewMessage\",\"message\":{\"@type\":\"message\","
                  "\"id\":10,\"chat_id\":100,\"date\":1700000002,"
                  "\"content\":{\"@type\":\"messageText\",\"text\":{\"@type\":\"formattedText\","
                  "\"text\":\"realtime\"}}}}");
        CHECK(ws_read_message(fd, message, sizeof(message), &message_len));
        CHECK_CONTAINS(message, "\"event\":\"updateNewMessage\"");
        CHECK_CONTAINS(message, "realtime");

        /* 10. Метод вне allowlist не уходит в TDLib. */
        CHECK(ws_send_text(fd, "{\"id\":11,\"method\":\"getSupergroupMembers\"}"));
        CHECK(ws_read_message(fd, message, sizeof(message), &message_len));
        CHECK_CONTAINS(message, "\"id\":11,\"ok\":false");
        CHECK_CONTAINS(message, "method_not_allowed");
        pthread_mutex_lock(&mock.lock);
        const size_t pending_requests = mock.request_count;
        pthread_mutex_unlock(&mock.lock);
        CHECK(pending_requests == 0);

        uint8_t close_frame[16];
        const size_t close_len = ws_client_frame(close_frame, TG_WS_OP_CLOSE, NULL, 0);
        (void)send_all(fd, close_frame, close_len);
        (void)close(fd);
    }

    server.stop = 1;
    (void)pthread_join(thread, NULL);
    tg_httpd_destroy(srv);
    tg_tdlib_worker_destroy(worker);
    tg_tdlib_router_destroy(router);
    tg_auth_destroy(auth);
    mock_destroy(&mock);
    tg_vfs_release(vfs);

    (void)unlink(path);
    (void)rmdir(dir);

    if (g_failures != 0) {
        (void)fprintf(stderr, "test_integration: %d проверок провалено\n", g_failures);
        return 1;
    }
    (void)printf("test_integration: ok\n");
    return 0;
}

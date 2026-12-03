/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_HTTPD_H
#define TGPWA_HTTPD_H

#include <signal.h>

#include "tgpwa/auth.h"
#include "tgpwa/common.h"
#include "tgpwa/license_client.h"
#include "tgpwa/media.h"
#include "tgpwa/push.h"
#include "tgpwa/session.h"
#include "tgpwa/tdlib_router.h"
#include "tgpwa/tdlib_worker.h"
#include "tgpwa/vfs.h"

#ifdef __cplusplus
extern "C" {
#endif

/* HTTP/1.1 + WebSocket сервер на epoll: статика из in-memory VFS, ETag/304,
 * keep-alive, ограничения заголовков и WS-фреймов. Один поток — весь ввод-вывод
 * в одном epoll-цикле; TDLib-поток общается с ним через tg_mpq (этап 8). */

#define TG_HTTPD_MAX_CONN 128
#define TG_HTTPD_REQUEST_MAX (12u * 1024u)
#define TG_HTTPD_HEADER_MAX (8u * 1024u)
#define TG_HTTPD_WS_MAX_PAYLOAD (64u * 1024u)

typedef struct tg_httpd tg_httpd_t;

/* Периодический тик (heartbeat лицензии и т.п.). */
typedef void (*tg_httpd_tick_fn)(void *user, uint64_t now_ms);

/* История платежей через сервер лицензий: заполняет out сырым JSON
 * {"payments":[...]}. NULL — /api/billing/history отвечает 501. */
typedef tg_status_t (*tg_httpd_billing_history_fn)(void *user, char *out, size_t out_size,
                                                   size_t *out_len);

typedef struct {
    const char *host;    /* по умолчанию 127.0.0.1 */
    uint16_t port;       /* 0 — выбрать свободный порт */
    tg_vfs_t *vfs;       /* бандл PWA; владение остаётся у вызывающего */
    const char *origin;  /* ожидаемый Origin для WS; NULL — не проверять */
    tg_license_state_t *license; /* состояние для /api/session (может быть NULL) */
    /* TDLib-воркер и JSON-роутер (владение остаётся у вызывающего).
     * NULL — WS отвечает 503 tdlib_not_ready. */
    tg_tdlib_worker_t *tdlib;
    tg_tdlib_router_t *router;
    /* Авторизация TDLib и отпечаток устройства (может быть NULL). */
    tg_auth_t *auth;
    /* Реестр медиафайлов TDLib (может быть NULL — /media и /download отвечают 404). */
    tg_media_t *media;
    /* Web Push (может быть NULL — push-эндпоинты отвечают 404). */
    tg_push_t *push;
    /* Аутентификация PWA. Если password и sessions заданы, /api/login обязателен,
     * а /ws требует валидную cookie-сессию. NULL — режим без пароля (только
     * для отладки, сервер пишет предупреждение). */
    const tg_password_t *password;
    tg_session_store_t *sessions;
    tg_httpd_tick_fn tick;
    void *tick_user;
    tg_httpd_billing_history_fn billing_history;
    void *billing_history_user;
} tg_httpd_config_t;

tg_httpd_t *tg_httpd_create(const tg_httpd_config_t *cfg);
/* Блокирующий цикл до *stop != 0. Возвращает EXIT_SUCCESS/EXIT_FAILURE. */
int tg_httpd_run(tg_httpd_t *srv, volatile sig_atomic_t *stop);
uint16_t tg_httpd_port(const tg_httpd_t *srv);
void tg_httpd_destroy(tg_httpd_t *srv);

/* Загружает каталог PWA в VFS (рекурсивно, без symlink, лимиты размера).
 * Версия — "local"; mlock не вызывается (это делает сервер и fail-closed). */
tg_status_t tg_vfs_load_dir(const char *root, tg_vfs_t **out);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_HTTPD_H */

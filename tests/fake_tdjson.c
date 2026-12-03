/* SPDX-License-Identifier: AGPL-3.0-only */
/* Минимальная имитация C-API libtdjson для теста dlopen-загрузчика.
 * Собирается как разделяемая библиотека; тест получает её путь через
 * TGPWA_FAKE_TDJSON и управляет поведением через fake_* функции. */
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#define FAKE_BUF 4096

static char g_last[FAKE_BUF];
static char g_response[FAKE_BUF];
static char g_execute[FAKE_BUF];
static int g_has_response;
static int g_destroyed;
static void (*g_log_cb)(int, const char *);

/* Обязательные символы TDLib. */
void *td_json_client_create(void);
void td_json_client_send(void *client, const char *request);
const char *td_json_client_receive(void *client, double timeout);
void td_json_client_destroy(void *client);
const char *td_json_client_execute(void *client, const char *request);
void td_set_log_message_callback(int max_verbosity_level, void (*callback)(int, const char *));

/* Управление из теста. */
const char *fake_last_request(void);
void fake_set_response(const char *json);
void fake_set_execute_result(const char *json);
void fake_reset(void);
int fake_destroy_count(void);

void *td_json_client_create(void)
{
    static int marker;
    return &marker;
}

void td_json_client_send(void *client, const char *request)
{
    (void)client;
    if (request == NULL) {
        g_last[0] = '\0';
        return;
    }
    (void)snprintf(g_last, sizeof(g_last), "%s", request);
}

const char *td_json_client_receive(void *client, double timeout)
{
    (void)client;
    (void)timeout;
    if (!g_has_response) {
        return NULL;
    }
    g_has_response = 0;
    return g_response;
}

void td_json_client_destroy(void *client)
{
    (void)client;
    g_destroyed++;
}

const char *td_json_client_execute(void *client, const char *request)
{
    (void)client;
    (void)request;
    return g_execute;
}

void td_set_log_message_callback(int max_verbosity_level, void (*callback)(int, const char *))
{
    g_log_cb = callback;
    if (callback != NULL && max_verbosity_level >= 3) {
        callback(3, "fake tdlib: библиотека загружена\n");
    }
}

const char *fake_last_request(void)
{
    return g_last;
}

void fake_set_response(const char *json)
{
    (void)snprintf(g_response, sizeof(g_response), "%s", json != NULL ? json : "");
    g_has_response = 1;
}

void fake_set_execute_result(const char *json)
{
    (void)snprintf(g_execute, sizeof(g_execute), "%s", json != NULL ? json : "");
}

void fake_reset(void)
{
    g_last[0] = '\0';
    g_response[0] = '\0';
    g_execute[0] = '\0';
    g_has_response = 0;
    g_destroyed = 0;
    (void)g_log_cb;
}

int fake_destroy_count(void)
{
    return g_destroyed;
}

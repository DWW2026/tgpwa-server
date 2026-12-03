/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_TDLIB_DL_H
#define TGPWA_TDLIB_DL_H

#include "tgpwa/common.h"
#include "tgpwa/tdlib_worker.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Загрузка libtdjson в рантайме через dlopen.
 *
 * Позволяет собирать сервер без TDLib и подключать библиотеку из релиза
 * (предсобранную) или системную. Обёртка отдаёт tg_tdlib_backend_t для
 * tg_tdlib_worker; клиент TDLib создаётся в tg_tdlib_dl_backend() и
 * уничтожается в tg_tdlib_dl_close(). */

typedef struct tg_tdlib_dl tg_tdlib_dl_t;

/* explicit_path == NULL: TGPWA_TDJSON_PATH, затем стандартные имена/пути.
 * Возвращает NULL только при нехватке памяти; если библиотека не найдена или
 * не загрузилась, объект создаётся с описанием ошибки — проверяйте
 * tg_tdlib_dl_path() (NULL означает, что загрузка не удалась) и
 * tg_tdlib_dl_error(). Явно заданный путь не подменяется системной копией. */
tg_tdlib_dl_t *tg_tdlib_dl_open(const char *explicit_path);
void tg_tdlib_dl_close(tg_tdlib_dl_t *dl);

const char *tg_tdlib_dl_error(const tg_tdlib_dl_t *dl);
/* Путь загруженной библиотеки или NULL, если загрузка не удалась. */
const char *tg_tdlib_dl_path(const tg_tdlib_dl_t *dl);

/* Создаёт клиент TDLib (однократно) и заполняет backend (send/receive/user).
 * TG_ERR_STATE — библиотека не загружена или клиент не создан. */
tg_status_t tg_tdlib_dl_backend(tg_tdlib_dl_t *dl, tg_tdlib_backend_t *out);

/* Синхронный td_json_client_execute. Доступен, если TDLib его экспортирует и
 * клиент уже создан через tg_tdlib_dl_backend(). */
bool tg_tdlib_dl_has_execute(const tg_tdlib_dl_t *dl);
const char *tg_tdlib_dl_execute(tg_tdlib_dl_t *dl, const char *request);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_TDLIB_DL_H */

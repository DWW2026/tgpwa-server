/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_SECURE_H
#define TGPWA_SECURE_H

#include "tgpwa/common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Зануление секрета, устойчивое к оптимизациям компилятора
 * (реализация в crypto.c, OPENSSL_cleanse). */
void tg_secure_zero(void *p, size_t len);

/* Снижает вероятность утечки секретов из процесса:
 * PR_SET_DUMPABLE=0 (нет ptrace/core), RLIMIT_CORE=0. */
tg_status_t tg_harden_process(void);

/* Аллокация странично-выровненной памяти с mlock + MADV_DONTDUMP.
 * Возвращает NULL, если mlock не удался: политика fail-closed, секреты
 * не должны попадать в swap. Освобождать только tg_secure_free() с тем же len. */
void *tg_secure_alloc(size_t len);
void tg_secure_free(void *ptr, size_t len);

/* mlock/munlock произвольного региона (например, VFS-бандла в арене). */
tg_status_t tg_mlock_region(const void *ptr, size_t len);
tg_status_t tg_munlock_region(const void *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_SECURE_H */

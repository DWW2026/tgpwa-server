/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef TGPWA_ARENA_H
#define TGPWA_ARENA_H

#include "tgpwa/common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct tg_arena_block tg_arena_block_t;

/* Bump-аллокатор: всё освобождается сразу через reset/destroy.
 * Не потокобезопасен — арена принадлежит одному потоку. */
typedef struct {
    tg_arena_block_t *head;
    size_t block_size;
    size_t bytes_used;
} tg_arena_t;

#define TG_ARENA_DEFAULT_BLOCK (64u * 1024u)

tg_status_t tg_arena_init(tg_arena_t *arena, size_t block_size);
void *tg_arena_alloc(tg_arena_t *arena, size_t size, size_t align);
void *tg_arena_calloc(tg_arena_t *arena, size_t count, size_t size, size_t align);
char *tg_arena_strdup(tg_arena_t *arena, const char *s);
char *tg_arena_strndup(tg_arena_t *arena, const char *s, size_t len);
void tg_arena_reset(tg_arena_t *arena);
void tg_arena_destroy(tg_arena_t *arena);

/* Сколько байт выдано из арены с момента init/reset (включая выравнивание). */
size_t tg_arena_bytes_used(const tg_arena_t *arena);

#ifdef __cplusplus
}
#endif

#endif /* TGPWA_ARENA_H */

/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/arena.h"

#include <stdlib.h>
#include <string.h>

/* data[] идёт после 4 машинных слов, поэтому смещение кратно 32 байтам
 * на 64-битных платформах, а malloc/calloc выравнивает блок на 16. */
struct tg_arena_block {
    tg_arena_block_t *next;
    size_t size;
    size_t used;
    size_t reserved;
    unsigned char data[];
};

static size_t align_up(size_t value, size_t align)
{
    return (value + align - 1u) & ~(align - 1u);
}

static tg_arena_block_t *block_new(size_t size)
{
    tg_arena_block_t *blk = calloc(1, sizeof(*blk) + size);
    if (blk == NULL) {
        return NULL;
    }
    blk->size = size;
    blk->used = 0;
    blk->next = NULL;
    return blk;
}

tg_status_t tg_arena_init(tg_arena_t *arena, size_t block_size)
{
    if (arena == NULL) {
        return TG_ERR_INVAL;
    }
    memset(arena, 0, sizeof(*arena));
    arena->block_size = (block_size != 0) ? block_size : TG_ARENA_DEFAULT_BLOCK;
    return TG_OK;
}

void *tg_arena_alloc(tg_arena_t *arena, size_t size, size_t align)
{
    if (arena == NULL || size == 0) {
        return NULL;
    }
    if (align == 0) {
        align = 16;
    }
    /* Больше 16 не гарантируем: под страничные буферы используется mmap. */
    if ((align & (align - 1u)) != 0u || align > 16u) {
        return NULL;
    }

    const size_t need = align_up(size, align);

    for (tg_arena_block_t *blk = arena->head; blk != NULL; blk = blk->next) {
        const size_t off = align_up(blk->used, align);
        if (off <= blk->size && need <= blk->size - off) {
            blk->used = off + need;
            arena->bytes_used += need;
            return blk->data + off;
        }
    }

    tg_arena_block_t *blk = block_new(TG_MAX(arena->block_size, need));
    if (blk == NULL) {
        return NULL;
    }
    blk->next = arena->head;
    arena->head = blk;
    blk->used = need;
    arena->bytes_used += need;
    return blk->data;
}

void *tg_arena_calloc(tg_arena_t *arena, size_t count, size_t size, size_t align)
{
    if (size != 0 && count > (SIZE_MAX / size)) {
        return NULL;
    }
    const size_t total = count * size;
    void *p = tg_arena_alloc(arena, total, align);
    if (p != NULL) {
        memset(p, 0, total);
    }
    return p;
}

char *tg_arena_strndup(tg_arena_t *arena, const char *s, size_t len)
{
    if (s == NULL) {
        return NULL;
    }
    char *p = tg_arena_alloc(arena, len + 1u, 1);
    if (p == NULL) {
        return NULL;
    }
    memcpy(p, s, len);
    p[len] = '\0';
    return p;
}

char *tg_arena_strdup(tg_arena_t *arena, const char *s)
{
    if (s == NULL) {
        return NULL;
    }
    return tg_arena_strndup(arena, s, strlen(s));
}

void tg_arena_reset(tg_arena_t *arena)
{
    if (arena == NULL) {
        return;
    }
    tg_arena_block_t *blk = arena->head;
    while (blk != NULL) {
        tg_arena_block_t *next = blk->next;
        free(blk);
        blk = next;
    }
    arena->head = NULL;
    arena->bytes_used = 0;
}

void tg_arena_destroy(tg_arena_t *arena)
{
    if (arena == NULL) {
        return;
    }
    tg_arena_reset(arena);
    arena->block_size = 0;
}

size_t tg_arena_bytes_used(const tg_arena_t *arena)
{
    return (arena != NULL) ? arena->bytes_used : 0;
}

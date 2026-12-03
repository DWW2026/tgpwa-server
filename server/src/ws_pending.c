/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/ws_pending.h"

#include <stdlib.h>
#include <string.h>

#define TG_WS_PENDING_DEFAULT_TTL_MS 60000u

typedef struct {
    bool used;
    uint64_t id;
    void *conn;
    uint64_t expires_ms;
} pending_entry_t;

struct tg_ws_pending {
    pending_entry_t *entries;
    size_t capacity;
    size_t used;
    uint64_t ttl_ms;
};

static bool entry_expired(const pending_entry_t *entry, uint64_t now_ms)
{
    return entry->used && now_ms >= entry->expires_ms;
}

tg_ws_pending_t *tg_ws_pending_create(size_t capacity, uint64_t ttl_ms)
{
    if (capacity == 0) {
        return NULL;
    }
    tg_ws_pending_t *pending = calloc(1, sizeof(*pending));
    if (pending == NULL) {
        return NULL;
    }
    pending->entries = calloc(capacity, sizeof(*pending->entries));
    if (pending->entries == NULL) {
        free(pending);
        return NULL;
    }
    pending->capacity = capacity;
    pending->ttl_ms = (ttl_ms == 0) ? TG_WS_PENDING_DEFAULT_TTL_MS : ttl_ms;
    return pending;
}

void tg_ws_pending_destroy(tg_ws_pending_t *pending)
{
    if (pending == NULL) {
        return;
    }
    free(pending->entries);
    free(pending);
}

static size_t find_id(const tg_ws_pending_t *pending, uint64_t id)
{
    for (size_t i = 0; i < pending->capacity; i++) {
        if (pending->entries[i].used && pending->entries[i].id == id) {
            return i;
        }
    }
    return pending->capacity;
}

static size_t find_slot(tg_ws_pending_t *pending, uint64_t now_ms)
{
    size_t oldest = pending->capacity;
    uint64_t oldest_expires = UINT64_MAX;
    for (size_t i = 0; i < pending->capacity; i++) {
        pending_entry_t *entry = &pending->entries[i];
        if (!entry->used) {
            return i;
        }
        if (entry_expired(entry, now_ms)) {
            return i;
        }
        if (entry->expires_ms < oldest_expires) {
            oldest_expires = entry->expires_ms;
            oldest = i;
        }
    }
    return oldest;
}

bool tg_ws_pending_add(tg_ws_pending_t *pending, uint64_t id, void *conn, uint64_t now_ms)
{
    if (pending == NULL || id == 0 || conn == NULL) {
        return false;
    }
    size_t slot = find_id(pending, id);
    if (slot == pending->capacity) {
        slot = find_slot(pending, now_ms);
        if (slot == pending->capacity) {
            return false;
        }
        if (!pending->entries[slot].used) {
            pending->used++;
        }
    }
    pending_entry_t *entry = &pending->entries[slot];
    entry->used = true;
    entry->id = id;
    entry->conn = conn;
    entry->expires_ms = now_ms + pending->ttl_ms;
    return true;
}

bool tg_ws_pending_remove(tg_ws_pending_t *pending, uint64_t id)
{
    if (pending == NULL) {
        return false;
    }
    const size_t slot = find_id(pending, id);
    if (slot == pending->capacity) {
        return false;
    }
    memset(&pending->entries[slot], 0, sizeof(pending->entries[slot]));
    pending->used--;
    return true;
}

void *tg_ws_pending_take(tg_ws_pending_t *pending, uint64_t id, uint64_t now_ms)
{
    if (pending == NULL) {
        return NULL;
    }
    const size_t slot = find_id(pending, id);
    if (slot == pending->capacity) {
        return NULL;
    }
    pending_entry_t *entry = &pending->entries[slot];
    void *conn = entry->conn;
    const bool expired = entry_expired(entry, now_ms);
    memset(entry, 0, sizeof(*entry));
    pending->used--;
    return expired ? NULL : conn;
}

void tg_ws_pending_remove_conn(tg_ws_pending_t *pending, void *conn)
{
    if (pending == NULL || conn == NULL) {
        return;
    }
    for (size_t i = 0; i < pending->capacity; i++) {
        pending_entry_t *entry = &pending->entries[i];
        if (entry->used && entry->conn == conn) {
            memset(entry, 0, sizeof(*entry));
            pending->used--;
        }
    }
}

size_t tg_ws_pending_purge(tg_ws_pending_t *pending, uint64_t now_ms)
{
    if (pending == NULL) {
        return 0;
    }
    size_t removed = 0;
    for (size_t i = 0; i < pending->capacity; i++) {
        pending_entry_t *entry = &pending->entries[i];
        if (entry_expired(entry, now_ms)) {
            memset(entry, 0, sizeof(*entry));
            pending->used--;
            removed++;
        }
    }
    return removed;
}

size_t tg_ws_pending_count(const tg_ws_pending_t *pending)
{
    return (pending != NULL) ? pending->used : 0;
}

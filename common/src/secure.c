/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tgpwa/secure.h"

#include <errno.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <unistd.h>

#include "tgpwa/log.h"

static size_t page_align(size_t len)
{
    const long page = sysconf(_SC_PAGESIZE);
    const size_t page_size = (page > 0) ? (size_t)page : 4096u;
    if (len == 0) {
        return page_size;
    }
    return (len + page_size - 1u) & ~(page_size - 1u);
}

tg_status_t tg_harden_process(void)
{
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
        TG_LOG_ERROR("prctl(PR_SET_DUMPABLE, 0): %s", strerror(errno));
        return TG_ERR_IO;
    }

    struct rlimit no_core = { 0, 0 };
    if (setrlimit(RLIMIT_CORE, &no_core) != 0) {
        TG_LOG_WARN("setrlimit(RLIMIT_CORE, 0): %s", strerror(errno));
    }
    return TG_OK;
}

void *tg_secure_alloc(size_t len)
{
    const size_t size = page_align(len);
    void *ptr = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ptr == MAP_FAILED) {
        TG_LOG_ERROR("mmap(%zu): %s", size, strerror(errno));
        return NULL;
    }

    /* Секреты не должны попадать в core-дамп даже при аварии. */
    (void)madvise(ptr, size, MADV_DONTDUMP);

    if (mlock(ptr, size) != 0) {
        TG_LOG_ERROR("mlock(%zu) не удался: %s — проверьте LimitMEMLOCK", size, strerror(errno));
        (void)munmap(ptr, size);
        return NULL;
    }
    return ptr;
}

void tg_secure_free(void *ptr, size_t len)
{
    if (ptr == NULL) {
        return;
    }
    const size_t size = page_align(len);
    memset(ptr, 0, size);
    (void)munlock(ptr, size);
    (void)munmap(ptr, size);
}

tg_status_t tg_mlock_region(const void *ptr, size_t len)
{
    if (ptr == NULL || len == 0) {
        return TG_ERR_INVAL;
    }
    const long page = sysconf(_SC_PAGESIZE);
    const size_t page_size = (page > 0) ? (size_t)page : 4096u;

    const uintptr_t start = (uintptr_t)ptr & ~(uintptr_t)(page_size - 1u);
    const uintptr_t end = ((uintptr_t)ptr + len + page_size - 1u) & ~(uintptr_t)(page_size - 1u);

    if (mlock((const void *)start, end - start) != 0) {
        TG_LOG_ERROR("mlock(%zu) региона: %s", (size_t)(end - start), strerror(errno));
        return TG_ERR_IO;
    }
    return TG_OK;
}

tg_status_t tg_munlock_region(const void *ptr, size_t len)
{
    if (ptr == NULL || len == 0) {
        return TG_ERR_INVAL;
    }
    const long page = sysconf(_SC_PAGESIZE);
    const size_t page_size = (page > 0) ? (size_t)page : 4096u;

    const uintptr_t start = (uintptr_t)ptr & ~(uintptr_t)(page_size - 1u);
    const uintptr_t end = ((uintptr_t)ptr + len + page_size - 1u) & ~(uintptr_t)(page_size - 1u);

    if (munlock((const void *)start, end - start) != 0) {
        return TG_ERR_IO;
    }
    return TG_OK;
}

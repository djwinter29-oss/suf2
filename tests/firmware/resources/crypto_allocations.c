// SPDX-License-Identifier: BSD-3-Clause
/* Linux test-only linker wrapping; measures requested bytes, not allocator overhead. */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

void *__real_calloc(size_t count, size_t size);
void __real_free(void *pointer);
static size_t live, peak, allocations;
typedef union {
    max_align_t align;
    size_t bytes;
} header_t;

void *__wrap_calloc(size_t count, size_t size)
{
    if (size && count > (SIZE_MAX - sizeof(header_t)) / size) return NULL;
    size_t bytes = count * size;
    header_t *header = __real_calloc(1, sizeof *header + bytes);
    if (!header) return NULL;
    header->bytes = bytes;
    live += bytes;
    if (live > peak) peak = live;
    allocations++;
    return header + 1;
}

void __wrap_free(void *pointer)
{
    if (!pointer) return;
    header_t *header = (header_t *)pointer - 1;
    live -= header->bytes;
    __real_free(header);
}

void suf2_test_alloc_reset(void)
{
    peak = live;
    allocations = 0;
}

int suf2_test_alloc_report(const char *phase)
{
    printf("{\"phase\":\"%s\",\"peak_requested_bytes\":%zu,\"allocations\":%zu,\"live_requested_bytes\":%zu}\n",
           phase, peak, allocations, live);
    if (live) fputs("Crypto provider retained wrapped allocations after finalization\n", stderr);
    return live != 0;
}

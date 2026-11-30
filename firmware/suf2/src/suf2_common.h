// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_common.h
 * @brief Private helpers shared by SUF2 implementation units.
 */
#ifndef SUF2_COMMON_H
#define SUF2_COMMON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "suf2/suf2.h"
#include "suf2/suf2_crypto.h"

#define SUF2_ADDRESS_LIMIT 0x100000000ull

static inline uint32_t suf2_internal_rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t suf2_internal_rd64(const uint8_t *p)
{
    return (uint64_t)suf2_internal_rd32(p) | ((uint64_t)suf2_internal_rd32(p + 4) << 32);
}

static inline void suf2_internal_wr32(uint8_t *p, uint32_t value)
{
    for (unsigned i = 0; i < 4; i++) p[i] = (uint8_t)(value >> (8 * i));
}

static inline bool suf2_internal_all_zero(const uint8_t *p, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= p[i];
    return acc == 0;
}

static inline bool suf2_internal_equal_ct(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= (uint8_t)(a[i] ^ b[i]);
    return acc == 0;
}

static inline suf2_status_t suf2_internal_sha256(const uint8_t *a, uint32_t alen, const uint8_t *b,
                                                 uint32_t blen, uint8_t digest[SUF2_DIGEST_SIZE])
{
    suf2_sha256_t ctx;
    suf2_status_t st = suf2_sha256_start(&ctx);
    if (st != SUF2_OK) return st;
    st = suf2_sha256_update(&ctx, a, alen);
    if (st == SUF2_OK && blen) st = suf2_sha256_update(&ctx, b, blen);
    suf2_status_t fin = suf2_sha256_finish(&ctx, digest);
    return st != SUF2_OK ? st : fin;
}

#endif

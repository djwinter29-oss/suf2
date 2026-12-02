// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
#pragma once

#include "update_types.h"

#define SUF2_ADDRESS_LIMIT 0x100000000ull

static inline void boot_internal_erase(void *data, size_t length)
{
    volatile uint8_t *bytes = data;
    while (length--) *bytes++ = 0;
}

static inline uint32_t boot_internal_rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void boot_internal_wr32(uint8_t *p, uint32_t value)
{
    for (unsigned i = 0; i < 4; i++) p[i] = (uint8_t)(value >> (8 * i));
}

static inline bool boot_internal_equal_ct(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= (uint8_t)(a[i] ^ b[i]);
    return acc == 0;
}

static inline suf2_status_t boot_internal_sha256(const uint8_t *a, uint32_t alen, const uint8_t *b,
                                                 uint32_t blen, uint8_t digest[SUF2_DIGEST_SIZE])
{
    if (alen > UINT32_MAX - blen) return SUF2_E_ARGUMENT;
    suf2_region_t ctx = SUF2_REGION_INITIALIZER;
    suf2_status_t st = suf2_region_init(&ctx, alen + blen);
    if (st != SUF2_OK) return st;
    st = suf2_region_update(&ctx, a, alen);
    if (st == SUF2_OK && blen) st = suf2_region_update(&ctx, b, blen);
    suf2_status_t fin = suf2_region_finish(&ctx, st == SUF2_OK ? digest : NULL);
    return st != SUF2_OK ? st : fin;
}

#define SUF2_MAGIC_START0 0x32465553u
#define SUF2_MAGIC_START1 0x9E5D5157u
#define SUF2_MAGIC_END 0x0AB16F30u
#define SUF2_UF2_FLAG_FAMILY_ID 0x00002000u
#define SUF2_BLOCK_FLAGS 0x00002001u
#define SUF2_ENVELOPE_SIZE 44u
#define SUF2_MAX_CONTENT SUF2_BLOCK_PLAINTEXT_MAX
#define SUF2_CONTENT_OFFSET (32u + SUF2_ENVELOPE_SIZE)

#define SUF2_TRANSPORT_IMAGE 8u
#define SUF2_TRANSPORT_IMAGE_ENCRYPTED 9u

#define SUF2_MANIFEST_HEADER_SIZE 56u
#define SUF2_REGION_ENTRY_SIZE 40u
#define SUF2_MANIFEST_FIXED_SIZE 120u
static inline uint32_t boot_internal_policy_manifest_limit(const boot_policy_t *policy)
{
    return SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE * policy->max_regions;
}

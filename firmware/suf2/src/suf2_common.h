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

#include "suf2/suf2_types.h"
#include "port/suf2_crypto_port.h"

/** @brief Exclusive upper bound of the 32-bit address space. */
#define SUF2_ADDRESS_LIMIT 0x100000000ull

/**
 * @brief Clear a byte range through volatile writes.
 * @param data Writable storage with room for @p length bytes.
 * @param length Number of bytes to erase.
 *
 * Used to discard retained keys, crypto contexts, and temporary plaintext.
 */
static inline void suf2_internal_erase(void *data, size_t length)
{
    volatile uint8_t *bytes = data;
    while (length--) *bytes++ = 0;
}

/**
 * @brief Decode one little-endian 32-bit integer.
 * @param p Pointer to at least four input bytes.
 * @return Decoded unsigned value.
 */
static inline uint32_t suf2_internal_rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/**
 * @brief Decode one little-endian 64-bit integer.
 * @param p Pointer to at least eight input bytes.
 * @return Decoded unsigned value.
 */
static inline uint64_t suf2_internal_rd64(const uint8_t *p)
{
    return (uint64_t)suf2_internal_rd32(p) | ((uint64_t)suf2_internal_rd32(p + 4) << 32);
}

/**
 * @brief Encode one 32-bit integer in little-endian order.
 * @param p Destination with room for four bytes.
 * @param value Unsigned value to encode.
 */
static inline void suf2_internal_wr32(uint8_t *p, uint32_t value)
{
    for (unsigned i = 0; i < 4; i++) p[i] = (uint8_t)(value >> (8 * i));
}

/**
 * @brief Test whether every byte in a range is zero.
 * @param p First byte to inspect.
 * @param n Number of bytes to inspect.
 * @return `true` when all bytes are zero, including for an empty range.
 */
static inline bool suf2_internal_all_zero(const uint8_t *p, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= p[i];
    return acc == 0;
}

/**
 * @brief Compare two byte ranges without data-dependent early exit.
 * @param a First byte range.
 * @param b Second byte range.
 * @param n Number of bytes to compare.
 * @return `true` when all bytes match.
 */
static inline bool suf2_internal_equal_ct(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= (uint8_t)(a[i] ^ b[i]);
    return acc == 0;
}

/**
 * @brief Hash up to two byte ranges in sequence with SHA-256.
 * @param a First range; may be NULL only when @p alen is zero.
 * @param alen Length of @p a in bytes.
 * @param b Optional second range; read only when @p blen is nonzero.
 * @param blen Length of @p b in bytes.
 * @param digest Destination for the 32-byte digest.
 * @return SUF2_OK on success, otherwise the first SHA-256 backend error.
 */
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

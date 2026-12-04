// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_region.h
 * @brief Hash the exact plaintext bytes of one region.
 *
 * The caller reads the validated region in address order and compares the
 * digest with its authenticated manifest entry. This API does not read or
 * authorize storage; the manifest signature binds the region address and
 * length.
 */
#ifndef SUF2_SUF2_REGION_H
#define SUF2_SUF2_REGION_H

#include "suf2/suf2_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Caller-owned context for one region hash.
 *
 * Initialize with @ref SUF2_REGION_INITIALIZER. Do not inspect, copy, or move
 * an active context; serialize its operations. SHA context-size overrides
 * must match across the library, provider, and callers.
 */
typedef struct {
    suf2_sha256_t hash; /**< Private, address-stable provider context. */
    uint8_t state[16]; /**< Private length and lifecycle bookkeeping. */
} suf2_region_t;

/** @brief Initial value for a fresh @ref suf2_region_t. */
#define SUF2_REGION_INITIALIZER { { { 0 } }, { 0 } }

/**
 * @brief Start hashing a nonempty region.
 * @param region Initialized, inactive context.
 * @param length Exact plaintext length from the validated region table.
 * @return SUF2_OK, SUF2_E_ARGUMENT for an invalid context or zero length, or a
 *         provider error.
 *
 * Hashes only the supplied plaintext. Finish or cancel before reinitializing.
 */
suf2_status_t suf2_region_init(suf2_region_t *region, uint32_t length);

/**
 * @brief Add the next plaintext chunk.
 * @param region Active context initialized by @ref suf2_region_init.
 * @param data Input bytes; NULL is allowed only when @p length is zero.
 * @param length Number of bytes to add.
 * @return SUF2_OK, SUF2_E_ARGUMENT for invalid arguments or inactive context,
 *         SUF2_E_COVERAGE if the chunk exceeds the remaining length, or a
 *         provider error.
 *
 * Input must not overlap the context. Invalid arguments leave it unchanged.
 * Excess input or provider failure ends the hash, releases provider resources,
 * and retains the error until reinitialization.
 */
suf2_status_t suf2_region_update(suf2_region_t *region, const uint8_t *data, uint32_t length);

/**
 * @brief Finish the hash or cancel it without producing a digest.
 * @param region Active context, including one ended by a failed update.
 * @param digest Output for @ref SUF2_DIGEST_SIZE bytes, or NULL to cancel.
 * @return SUF2_OK, SUF2_E_COVERAGE for incomplete input when @p digest is
 *         non-NULL, SUF2_E_ARGUMENT for an invalid context, or the
 *         retained/provider error.
 *
 * Releases provider resources on every path. Writes @p digest only when the
 * exact length was consumed and finalization succeeds; otherwise it is
 * unchanged. Cancellation does not validate or authorize the region. Output
 * must not overlap the context; reinitialize before reuse.
 */
suf2_status_t suf2_region_finish(suf2_region_t *region, uint8_t digest[SUF2_DIGEST_SIZE]);

#ifdef __cplusplus
}
#endif
#endif

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_region.h
 * @brief Incremental hashing of one region's exact plaintext bytes.
 *
 * The integration validates the signed region table and storage mapping,
 * reads plaintext in increasing address order, and compares the resulting
 * digest with the authenticated manifest. This API does not read storage or
 * authorize an image. Region hashes contain plaintext only; the manifest
 * signature separately binds the region's address and length.
 */
#ifndef SUF2_SUF2_REGION_H
#define SUF2_SUF2_REGION_H

#include "suf2/suf2_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Caller-owned region hash context.
 *
 * Initialize with @ref SUF2_REGION_INITIALIZER before first use. Do not
 * inspect the members, copy an active context, or move it while hashing.
 * Serialize operations on each context. The SHA context-size override must
 * agree between the library, provider and callers.
 */
typedef struct {
    suf2_sha256_t hash; /**< Private, address-stable provider context. */
    uint8_t state[16]; /**< Private length and lifecycle bookkeeping. */
} suf2_region_t;

/** @brief Initial value for a fresh @ref suf2_region_t. */
#define SUF2_REGION_INITIALIZER { { { 0 } }, { 0 } }

/**
 * @brief Begin hashing one nonempty region.
 * @param region Initialized, inactive caller-owned context.
 * @param length Exact plaintext byte count from the validated region table.
 * @return SUF2_OK, SUF2_E_ARGUMENT for a missing/active context or zero length,
 *         or a cryptographic provider error.
 *
 * Adds no headers, descriptors or domain strings. Finish or cancel an active
 * calculation before reinitializing it.
 */
suf2_status_t suf2_region_init(suf2_region_t *region, uint32_t length);

/**
 * @brief Accumulate the next consecutive plaintext bytes.
 * @param region Active context initialized by @ref suf2_region_init.
 * @param data Plaintext bytes; may be NULL only when @p length is zero.
 * @param length Number of bytes to add.
 * @return SUF2_OK, SUF2_E_ARGUMENT for invalid arguments or an inactive
 *         context, SUF2_E_COVERAGE if the chunk exceeds the remaining length,
 *         or a cryptographic provider error.
 *
 * Input must not overlap the context. Chunk boundaries do not affect the
 * digest. Invalid arguments leave the calculation unchanged. Excess input or
 * provider failure ends the calculation, releases provider resources and
 * retains the failure until it is reinitialized.
 */
suf2_status_t suf2_region_update(suf2_region_t *region, const uint8_t *data, uint32_t length);

/**
 * @brief Finish an exact region hash, or cancel without publishing a digest.
 * @param region Active context, or one ended by a failed update.
 * @param digest Destination for SUF2_DIGEST_SIZE bytes; NULL explicitly
 *        cancels the calculation and discards its digest.
 * @return SUF2_OK, SUF2_E_COVERAGE for incomplete input when requesting a
 *         digest, SUF2_E_ARGUMENT for a missing/inactive context, or the
 *         retained/provider error.
 *
 * Releases provider resources on success, cancellation and failure. A
 * non-NULL output is written only when exactly the initialized length was
 * consumed and finalization succeeds; it remains unchanged otherwise.
 * Cancellation does not validate coverage or authorize a region. Reinitialize
 * before reuse. Output must not overlap the context.
 */
suf2_status_t suf2_region_finish(suf2_region_t *region, uint8_t digest[SUF2_DIGEST_SIZE]);

#ifdef __cplusplus
}
#endif
#endif

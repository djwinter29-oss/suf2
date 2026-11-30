// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_verify.h
 * @brief Private verification helpers shared by SUF2 implementation units.
 */
#ifndef SUF2_VERIFY_H
#define SUF2_VERIFY_H

#include <stddef.h>
#include <stdint.h>

#include "suf2/suf2.h"
#include "suf2_format.h"

/**
 * @brief Compute the largest serialized manifest allowed by the policy.
 * @param policy Valid policy with a bounded nonzero @p max_regions.
 * @return Fixed manifest size plus one entry per permitted region.
 */
static inline uint32_t suf2_internal_policy_manifest_limit(const suf2_policy_t *policy)
{
    return SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE * policy->max_regions;
}

/**
 * @brief Lexicographically compare two 32-byte unsigned big-endian integers.
 * @param a First 32-byte value.
 * @param b Second 32-byte value.
 * @return Negative, zero, or positive according to the unsigned ordering.
 */
static inline int suf2_internal_cmp32(const uint8_t *a, const uint8_t *b)
{
    for (size_t i = 0; i < 32; i++) {
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    }
    return 0;
}

/**
 * @brief Validate policy and target configuration before processing a package.
 * @param policy Protected product, key, and acceptance rules.
 * @param target Protected target address window and region alignment.
 * @return SUF2_OK for a usable configuration, otherwise SUF2_E_ARGUMENT.
 */
suf2_status_t suf2_internal_check_policy_arguments(const suf2_policy_t *policy,
                                                   const suf2_target_t *target);

/**
 * @brief Hash an image range through the caller-provided reader.
 * @param reader Initialized image reader.
 * @param offset Starting byte offset in the reader's view.
 * @param length Number of bytes to hash.
 * @param digest Destination for the 32-byte SHA-256 digest.
 * @return SUF2_OK on success; storage or crypto errors otherwise.
 */
suf2_status_t suf2_internal_hash_range(const suf2_reader_t *reader, uint32_t offset, uint32_t length,
                                       uint8_t digest[SUF2_DIGEST_SIZE]);

/**
 * @brief Parse a manifest and enforce local policy, target, and signature.
 * @param manifest Serialized manifest bytes.
 * @param length Number of available manifest bytes.
 * @param policy Protected local acceptance policy.
 * @param target Protected target address window.
 * @param info Destination for decoded fields after structural validation.
 * @return SUF2_OK when authorized, otherwise the specific format, policy,
 *         signature, or backend error.
 */
suf2_status_t suf2_internal_verify_manifest(const uint8_t *manifest, uint32_t length,
                                            const suf2_policy_t *policy, const suf2_target_t *target,
                                            suf2_manifest_t *info);

/**
 * @brief Check every signed region digest against the image reader.
 * @param info Structurally parsed and policy-checked manifest.
 * @param target Target window used to map signed addresses to reader offsets.
 * @param image Reader for the corresponding plaintext image.
 * @return SUF2_OK when every region matches; otherwise a storage, crypto, or
 *         plaintext-digest error.
 */
suf2_status_t suf2_internal_verify_regions(const suf2_manifest_t *info, const suf2_target_t *target,
                                           const suf2_reader_t *image);

#endif

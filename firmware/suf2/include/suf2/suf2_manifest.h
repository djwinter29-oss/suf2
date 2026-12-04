// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_manifest.h
 * @brief Authenticate a serialized manifest and expose borrowed views.
 *
 * The caller retains the serialized buffer for as long as it uses the returned
 * views. This API authenticates the manifest, not its image data.
 */
#ifndef SUF2_MANIFEST_H
#define SUF2_MANIFEST_H

#include "suf2/suf2_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Borrowed byte view of one serialized region entry.
 *
 * Integer fields remain serialized little-endian bytes. Use the accessors to
 * read them without alignment or host-endian assumptions; see specification
 * section 6.1 for the entry layout.
 */
typedef uint8_t suf2_manifest_region_view_t[40u];

/**
 * @brief Read an authenticated region's start address.
 * @param region Entry from a successful verification.
 * @return Signed start address.
 */
uint32_t suf2_manifest_region_start(const suf2_manifest_region_view_t region);

/**
 * @brief Read an authenticated region's plaintext length.
 * @param region Entry from a successful verification.
 * @return Signed length in bytes.
 */
uint32_t suf2_manifest_region_length(const suf2_manifest_region_view_t region);

/**
 * @brief Get an authenticated region's borrowed SHA-256 digest.
 * @param region Entry from a successful verification.
 * @return Pointer to @ref SUF2_DIGEST_SIZE bytes in the manifest.
 */
const uint8_t *suf2_manifest_region_digest(const suf2_manifest_region_view_t region);

/**
 * @brief Trusted local policy for manifest verification.
 *
 * Populate from protected local configuration, never package data.
 * @c family_id and @c max_regions are required. Non-NULL optional fields
 * enable their checks; NULL skips only that check. Keep referenced values
 * valid and unchanged during verification.
 */
typedef struct {
    uint32_t family_id; /**< Required expected signed target-family identifier. */
    uint32_t max_regions; /**< Required local region-count limit, from 1 through SUF2_MAX_REGIONS. */
    const uint8_t *product_name; /**< Optional SUF2_PRODUCT_NAME_SIZE zero-padded expected-name bytes. */
    const uint32_t *min_security_version; /**< Optional inclusive version floor. */
} suf2_manifest_policy_t;

/** @brief Per-call manifest verification result. */
typedef enum {
    SUF2_MANIFEST_OK = 0, /**< Authentication and policy checks succeeded. */
    SUF2_MANIFEST_INVALID_ARGUMENT, /**< Missing argument or invalid trusted policy. */
    SUF2_MANIFEST_INVALID_FORMAT, /**< Serialized manifest structure is invalid. */
    SUF2_MANIFEST_WRONG_PRODUCT, /**< Product name does not match policy. */
    SUF2_MANIFEST_WRONG_FAMILY, /**< Family ID does not match policy. */
    SUF2_MANIFEST_VERSION_TOO_OLD, /**< Security version is below the policy floor. */
    SUF2_MANIFEST_TOO_LARGE, /**< Manifest or region count exceeds its limit. */
    SUF2_MANIFEST_KEY_UNAVAILABLE, /**< Signing key is unavailable or unauthorized. */
    SUF2_MANIFEST_INVALID_SIGNATURE, /**< Signature is invalid or not low-S. */
    SUF2_MANIFEST_BACKEND_FAILED, /**< Key or cryptographic backend failed. */
} suf2_manifest_result_t;

/**
 * @brief Verify a manifest and return borrowed field views.
 * @param manifest Complete serialized manifest.
 * @param length Exact available byte length.
 * @param policy Trusted policy with required family ID and region limit.
 * @param creator Receives the borrowed NUL-terminated creator name.
 * @param timestamp Receives the borrowed eight-byte timestamp.
 * @param regions Receives the borrowed region table.
 * @param region_count Receives the authenticated entry count.
 * @return SUF2_MANIFEST_OK on success, otherwise a specific verification error.
 *
 * All arguments are required. The function checks encoding, exact length,
 * nonempty ordered nonadjacent regions, address bounds, required family and
 * region limits, and each supplied optional policy. Invalid optional
 * configuration is an argument error, not an omitted check. The version
 * floor is inclusive.
 *
 * Resolve the signing key through @ref suf2_get_public_key and verify the
 * signature construction in specification section 7.1. The key port must
 * return only keys authorized for manifest verification. Missing or
 * unauthorized keys reject the manifest; optional policy checks never disable
 * authentication.
 *
 * Outputs are written only on success and must not overlap each other or any
 * input. Separate calls may run concurrently if backend access is safe or
 * externally serialized.
 *
 * Views point directly into @p manifest. Keep it valid and unchanged while
 * using them; changing it invalidates the verification evidence. Do not free
 * the returned pointers separately.
 *
 * The creator name may be empty. The timestamp is informational, little-endian
 * UTC Unix seconds; zero means unknown. Use the region accessors to read each
 * entry without alignment or host-endian assumptions.
 *
 * This function does not verify image bytes, authorize destinations, enforce
 * encryption history, or maintain rollback state. Before install or boot, the
 * bootloader must validate destination policy, image coverage, and each region
 * digest, and retain the exact signed manifest for re-verification. Protecting
 * the version floor and any product check omitted here are also bootloader
 * responsibilities.
 */
suf2_manifest_result_t suf2_manifest_verify(const uint8_t *manifest, uint32_t length,
                                             const suf2_manifest_policy_t *policy,
                                             const char **creator,
                                             const uint8_t **timestamp,
                                             const suf2_manifest_region_view_t **regions,
                                             uint32_t *region_count);

#ifdef __cplusplus
}
#endif

#endif

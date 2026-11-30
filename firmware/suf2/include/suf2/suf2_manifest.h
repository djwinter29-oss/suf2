// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_manifest.h
 * @brief Manifest authentication and borrowed-view API.
 *
 * The receiver assembles and retains the complete serialized manifest.
 * Verification returns separate borrowed views of creator, timestamp, and
 * region bytes in one call, without copying them into a decoded manifest.
 * The caller owns and retains the serialized buffer backing those views.
 * This API authenticates the manifest, not the associated image bytes.
 */
#ifndef SUF2_MANIFEST_H
#define SUF2_MANIFEST_H

#include "suf2/suf2_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief One serialized region entry, viewed as bytes without decoding.
 *
 * Elements use the region-entry layout in specification section 6.1.
 * Integer fields remain little-endian byte sequences, not native integers.
 * The byte-array representation requires no native integer alignment.
 */
typedef uint8_t suf2_manifest_region_view_t[40u];

/**
 * @brief Decode the start address of an authenticated borrowed region.
 * @param region Non-NULL entry from a successful manifest verification.
 * @return Signed region start address, decoded without alignment assumptions.
 */
uint32_t suf2_manifest_region_start(const suf2_manifest_region_view_t region);

/**
 * @brief Decode the plaintext length of an authenticated borrowed region.
 * @param region Non-NULL entry from a successful manifest verification.
 * @return Signed region plaintext length in bytes.
 */
uint32_t suf2_manifest_region_length(const suf2_manifest_region_view_t region);

/**
 * @brief Borrow the signed SHA-256 digest of an authenticated region.
 * @param region Non-NULL entry from a successful manifest verification.
 * @return Pointer to SUF2_DIGEST_SIZE bytes, valid while the manifest is unchanged.
 */
const uint8_t *suf2_manifest_region_digest(const suf2_manifest_region_view_t region);

/**
 * @brief Trusted local acceptance policy for manifest verification.
 *
 * Supply values from protected local configuration, never manifest input.
 * Family matching and the region-count limit are mandatory. Each non-NULL
 * pointer member enables its corresponding optional check; NULL skips only
 * that check. A skipped check is a bootloader decision, not evidence that the
 * manifest satisfies that requirement. All referenced values must remain
 * valid and unchanged throughout verification.
 */
typedef struct {
    uint32_t family_id; /**< Required expected signed target-family identifier. */
    uint32_t max_regions; /**< Required local region-count limit, from 1 through SUF2_MAX_REGIONS. */
    const uint8_t *product_name; /**< Optional expected product name, pointing to SUF2_PRODUCT_NAME_SIZE fixed-width, zero-padded bytes. */
    const uint32_t *min_security_version; /**< Optional inclusive minimum signed security version. */
} suf2_manifest_policy_t;

/** @brief Per-call manifest verification result. */
typedef enum {
    SUF2_MANIFEST_OK = 0, /**< Manifest authentication and the supplied policy checks succeeded. */
    SUF2_MANIFEST_INVALID_ARGUMENT, /**< Missing input/output or invalid trusted configuration. */
    SUF2_MANIFEST_INVALID_FORMAT, /**< Serialized manifest structure is invalid. */
    SUF2_MANIFEST_WRONG_PRODUCT, /**< Signed product name does not match policy. */
    SUF2_MANIFEST_WRONG_FAMILY, /**< Signed family identifier does not match policy. */
    SUF2_MANIFEST_VERSION_TOO_OLD, /**< Signed security version is below the supplied minimum. */
    SUF2_MANIFEST_TOO_LARGE, /**< Manifest or region count exceeds the local limit. */
    SUF2_MANIFEST_KEY_UNAVAILABLE, /**< The selected key is missing or invalid in the backend. */
    SUF2_MANIFEST_INVALID_SIGNATURE, /**< Signature scalar validation or signature verification failed. */
    SUF2_MANIFEST_BACKEND_FAILED, /**< A key-port or cryptographic backend operation failed. */
} suf2_manifest_result_t;

/**
 * @brief Authenticate an assembled manifest and return borrowed field views.
 * @param manifest Non-NULL input containing the complete serialized manifest.
 * @param length Exact number of serialized bytes available at @p manifest.
 * @param policy Non-NULL trusted local policy with required family and region limit.
 * @param creator Non-NULL destination for a borrowed NUL-terminated creator-name pointer.
 * @param timestamp Non-NULL destination for a borrowed pointer to the eight
 *        little-endian timestamp bytes.
 * @param regions Non-NULL destination for a borrowed region-array pointer.
 * @param region_count Non-NULL destination for the decoded region count.
 * @return SUF2_MANIFEST_OK only when all checks succeed, otherwise a specific
 *         manifest verification failure.
 *
 * Always validate the encoding, exact length, structural region constraints,
 * and the implementation's SUF2_MAX_REGIONS bound. Always compare the signed
 * family to policy->family_id and require the region count not to exceed
 * policy->max_regions. Structural region checks include nonempty, ordered,
 * maximal regions without overlap or address overflow. Apply the optional
 * non-NULL policy checks.
 * When min_security_version is supplied, accept only signed security
 * versions greater than or equal to its value; equality is accepted.
 * Invalid supplied configuration returns SUF2_MANIFEST_INVALID_ARGUMENT;
 * it is not silently treated as an omitted check.
 *
 * Use the manifest's signing-key ID to resolve the
 * public key through suf2_get_public_key and verify the specification
 * section 7.1 signature construction, including domain separation, scalar
 * ranges, and low-S enforcement. NULL optional policy members never
 * disable authentication. The key backend must return only verification keys
 * authorized by the bootloader for this use; reject other IDs even if their
 * keys exist in a broader key store. Key lookup failure rejects the manifest.
 *
 * Publish all output pointers and the region count only on success; leave
 * every output unchanged on failure. Output destinations must not overlap
 * each other or any input. No global verification status is retained.
 * Separate calls may run concurrently with separate outputs if backend
 * access supports concurrency or is externally serialized.
 *
 * The returned views point directly into @p manifest. All inputs must remain
 * valid and unchanged throughout verification. Keep the manifest buffer valid
 * and unchanged for as long as any returned view is used; modification also
 * invalidates the verification evidence. The caller must not free these
 * pointers separately. No manifest-sized decoded output is created by this
 * API; implementations may use bounded scratch state for verification.
 *
 * The creator name is NUL-terminated and zero-padded; an empty name is valid.
 * Decode timestamp bytes as little-endian UTC Unix seconds; zero means unknown.
 * Both fields are informational, not proof of identity or freshness.
 * After success, region[i] (where region is the returned array pointer and
 * i < *region_count) selects one serialized entry containing its start address,
 * plaintext length, and SHA-256 digest. Use the region accessors to read these
 * fields without copying or depending on serialized offsets.
 * Decode other integer bytes explicitly;
 * do not cast timestamp or region bytes to native integer or decoded-region
 * struct pointers. Such casts assume alignment, host byte order, and native layout
 * that this interface does not guarantee.
 *
 * This function does not inspect image bytes, enforce encryption history,
 * maintain persistent anti-rollback state, or apply platform-specific
 * native-image/profile checks. The optional version floor is a bootloader
 * policy comparison; protecting and updating that floor is a platform duty.
 * Those checks remain required where applicable. Before installation or
 * execution, the bootloader must check every region against its trusted
 * destination bounds, alignment, and section rules, then verify complete
 * image coverage and every signed region digest. Signed addresses describe
 * the image; they do not establish which destinations the bootloader permits.
 * Product authorization remains the bootloader's responsibility when its
 * optional product-name check is omitted. Retain the exact signed manifest for install and boot
 * verification; field views are not a replacement for signature evidence.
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

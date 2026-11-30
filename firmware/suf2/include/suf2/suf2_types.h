// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_types.h
 * @brief Shared SUF2 public types, policy and manifest API.
 *
 * Shared types and constants used by the role-specific receiver,
 * verification, storage and disk interfaces. This header has no platform
 * dependencies or dynamic-allocation requirements.
 */
#ifndef SUF2_TYPES_H
#define SUF2_TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Size in bytes of one SUF2 transport block. */
#define SUF2_BLOCK_SIZE 512u
/** @brief Size in bytes of a SHA-256 digest. */
#define SUF2_DIGEST_SIZE 32u
/** @brief Size in bytes of an uncompressed P-256 public key (`0x04 || X || Y`). */
#define SUF2_PUBLIC_KEY_SIZE 65u
/** @brief Size in bytes of a raw P-256 signature (`r || s`). */
#define SUF2_SIGNATURE_SIZE 64u
/** @brief Size in bytes of an AES-256 key. */
#define SUF2_AES_KEY_SIZE 32u
/** @brief Size in bytes of the package encryption salt. */
#define SUF2_SALT_SIZE 16u
/** @brief Size in bytes of an AES-GCM authentication tag. */
#define SUF2_TAG_SIZE 16u
/** @brief Fixed serialized width of the product-name field. */
#define SUF2_PRODUCT_NAME_SIZE 12u

/** @brief Fixed maximum number of manifest regions and stable public-ABI bound. */
#define SUF2_MAX_REGIONS 4u

/** @brief Maximum serialized manifest size for this build, in bytes. */
#define SUF2_MAX_MANIFEST_SIZE (120u + 40u * SUF2_MAX_REGIONS)

/** @brief Caller-owned receipt-bitmap size for @p block_count blocks. */
#define SUF2_SESSION_BITMAP_BYTES(block_count) \
    ((block_count) / 8u + (((block_count) % 8u) != 0u))

/** @brief Required caller-owned byte size for opaque @ref suf2_session_t storage. */
#define SUF2_SESSION_STORAGE_SIZE \
    (SUF2_MAX_MANIFEST_SIZE + ((SUF2_MAX_MANIFEST_SIZE + 7u) / 8u) + 192u)

/**
 * @brief Result codes returned by SUF2 parsing, reception and verification.
 *
 * The codes distinguish malformed input, local-policy rejection,
 * cryptographic failure and storage failure. Functions document when a code
 * is returned directly or through an output parameter.
 */
typedef enum {
    SUF2_OK = 0, /**< Operation succeeded. */

    SUF2_E_BLOCK_FORMAT = 10, /**< Invalid block flags, payload size, or transport placeholders. */
    SUF2_E_BLOCK_BOUNDS, /**< Block number, block count, address, or offset exceeds local bounds. */
    SUF2_E_PACKAGE_MISMATCH, /**< A block conflicts with the active package's count, key ID, or salt. */
    SUF2_E_CONFLICTING_DUPLICATE, /**< A repeated block number has different original block bytes. */
    SUF2_E_BLOCK_COUNT, /**< Manifest or image block counts are inconsistent with the signed regions. */
    SUF2_E_PADDING, /**< Bytes after useful block content are not zero. */
    SUF2_E_SESSION_FAILED, /**< A matching block was dropped because the session had already failed. */
    SUF2_E_COVERAGE, /**< Manifest or image bytes do not cover the required ranges exactly. */

    SUF2_E_MANIFEST_FORMAT = 30, /**< Manifest encoding, names, region count, length, or order is invalid. */

    SUF2_E_POLICY_PRODUCT = 50, /**< Manifest product name does not match local policy. */
    SUF2_E_POLICY_ADDRESS, /**< A region lies outside the locally permitted address range or alignment. */
    SUF2_E_POLICY_SIZE, /**< Manifest, image, or region size exceeds a local limit. */
    SUF2_E_POLICY_ENCRYPTION_REQUIRED, /**< A plaintext image block violates the local encryption policy. */
    SUF2_E_POLICY_FAMILY, /**< Signed family identifier does not match local policy. */

    SUF2_E_UNKNOWN_KEY = 70, /**< No provisioned key has the requested identifier. */
    SUF2_E_SIGNATURE, /**< Signature scalar validation or ECDSA verification failed. */
    SUF2_E_NO_DECRYPTION_KEY, /**< Encrypted content was offered but no master key is provisioned. */
    SUF2_E_PLAINTEXT_DIGEST, /**< Stored plaintext does not match a signed region digest. */
    SUF2_E_CRYPTO_BACKEND, /**< A cryptographic backend operation or key validation failed. */
    SUF2_E_GCM_TAG, /**< AES-GCM authentication failed. */

    SUF2_E_STORAGE = 90, /**< A required storage operation failed. */
    SUF2_E_ARGUMENT, /**< A required argument, configuration, or API precondition is invalid. */
} suf2_status_t;

/**
 * @brief Get the stable short name for a SUF2 status code.
 * @param status Status code to name.
 * @return Pointer to a static, NUL-terminated name; returns `"UNKNOWN"` for
 *         values not defined by @ref suf2_status_t.
 */
const char *suf2_status_name(suf2_status_t status);

/* ---- Manifest ---------------------------------------------------------- */

/**
 * @brief One plaintext region described by a SUF2 manifest.
 *
 * This is a decoded in-memory representation; it does not include serialized
 * field offsets or the manifest signature. Treat parsed values as untrusted
 * until manifest verification succeeds.
 */
typedef struct {
    uint32_t start; /**< Region start address in the signed target address space. */
    uint32_t length; /**< Number of plaintext bytes covered by the region. */
    uint8_t digest[SUF2_DIGEST_SIZE]; /**< SHA-256 digest of exactly @p length region bytes. */
} suf2_region_t;

/**
 * @brief Decoded SUF2 manifest fields.
 *
 * Populated by @ref suf2_manifest_parse after structural validation. Parsing
 * does not establish signature validity or local-policy authorization.
 */
typedef struct {
    uint8_t product_name[SUF2_PRODUCT_NAME_SIZE]; /**< Fixed-width product name, zero-padded after its text. */
    uint32_t signing_key_id; /**< Identifier selecting the locally provisioned verification key. */
    uint32_t region_count; /**< Number of valid entries in @p regions. */
    uint64_t timestamp; /**< Informational package timestamp; not a freshness check. */
    uint32_t security_version; /**< Signed version value; rollback enforcement is platform policy. */
    uint32_t family_id; /**< Signed target-family identifier. */
    uint32_t length; /**< Exact serialized manifest length in bytes. */
    uint32_t included_length; /**< Sum of all region lengths in bytes. */
    suf2_region_t regions[SUF2_MAX_REGIONS]; /**< Parsed regions; only the first @ref region_count are valid. */
} suf2_manifest_t;

/**
 * @brief Parse and structurally validate a serialized manifest.
 * @param manifest Serialized manifest bytes.
 * @param length Number of bytes available at @p manifest.
 * @param out Destination for parsed fields, or NULL to validate without
 *        retaining them.
 * @return SUF2_OK for a structurally valid manifest, SUF2_E_ARGUMENT for a
 *         NULL input, or SUF2_E_MANIFEST_FORMAT for invalid encoding.
 *
 * This function does not verify the signature, compare local policy, or read
 * image bytes. See @ref suf2_verify_stored for full authorization and image
 * verification.
 */
suf2_status_t suf2_manifest_parse(const uint8_t *manifest, uint32_t length, suf2_manifest_t *out);

/**
 * @brief Compute the 16-byte package identifier for serialized manifest data.
 * @param manifest Bytes to hash; this function does not parse or authenticate
 *        them.
 * @param length Number of bytes at @p manifest; must be nonzero.
 * @param id Destination for the first 16 bytes of SHA-256.
 * @return SUF2_OK on success, SUF2_E_ARGUMENT for a NULL pointer or zero
 *         length, or a cryptographic backend error.
 */
suf2_status_t suf2_package_id(const uint8_t *manifest, uint32_t length, uint8_t id[16]);

/* ---- Storage ----------------------------------------------------------- */

/**
 * @brief Writable plaintext storage for one candidate image.
 *
 * The receiver writes candidate plaintext at offsets relative to the target's
 * `execution_base` and later reads those bytes back for verification. Treat
 * stored bytes as untrusted until candidate verification succeeds. The
 * platform decides how this storage maps to physical memory and must keep an
 * incomplete candidate ineligible for execution.
 */
typedef struct {
    void *ctx; /**< Opaque value passed to each callback; may be NULL. */
    /**
     * @brief Prepare the destination before this session's first image write.
     * @param ctx Opaque context configured for this storage object.
     * @return SUF2_OK on success; any other status fails reception.
     *
     * Optional. When supplied, called once immediately before the first image
     * write, not for manifest-only blocks.
     */
    suf2_status_t (*begin)(void *ctx);
    /**
     * @brief Store candidate plaintext at a target-relative offset.
     * @param ctx Opaque context configured for this storage object.
     * @param offset Byte offset relative to the target's `execution_base`.
     * @param data Source bytes to store.
     * @param len Number of bytes to store; nonzero for receiver writes.
     * @return SUF2_OK only if all bytes are stored; any other result is
     *         reported as SUF2_E_STORAGE by session reception.
     *
     * The bytes may not yet be covered by an authenticated manifest. The
     * destination must remain ineligible until final verification and commit.
     */
    suf2_status_t (*write)(void *ctx, uint32_t offset, const uint8_t *data, uint32_t len);
    /**
     * @brief Read stored plaintext for verification.
     * @param ctx Opaque context configured for this storage object.
     * @param offset Byte offset relative to the target's `execution_base`.
     * @param buf Destination for @p len bytes.
     * @param len Number of bytes to read.
     * @return SUF2_OK only when the requested bytes are returned; any other
     *         result causes the verification operation to fail.
     */
    suf2_status_t (*read)(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len);
} suf2_staging_t;

/**
 * @brief Read-only view of a staged or installed plaintext image.
 */
typedef struct {
    void *ctx; /**< Opaque value passed to the reader callback. */
    /**
     * @brief Read image bytes at a target-relative offset.
     * @param ctx Opaque context configured for this reader.
     * @param offset Byte offset from the policy's execution base.
     * @param buf Destination for @p len bytes.
     * @param len Number of bytes to read.
     * @return SUF2_OK only when the requested bytes are returned; other
     *         results fail verification.
     */
    suf2_status_t (*read)(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len);
} suf2_reader_t;

/* ---- Target and policy ------------------------------------------------- */

/** @brief One locally provisioned P-256 verification key. */
typedef struct {
    uint32_t id; /**< Nonzero identifier referenced by the signed manifest. */
    uint8_t public_key[SUF2_PUBLIC_KEY_SIZE]; /**< Uncompressed P-256 point (`0x04 || X || Y`). */
} suf2_signing_key_t;

/**
 * @brief Protected target address window used to check and map signed regions.
 *
 * This describes the local execution address space, not the region table.
 * Every signed region must fit in the same window. Storage callbacks receive
 * region offsets relative to @p execution_base.
 */
typedef struct {
    uint32_t execution_base; /**< Base address of the permitted execution window. */
    uint32_t max_image_size; /**< Nonzero size of the window `[execution_base, execution_base + max_image_size)`. */
    uint32_t region_alignment; /**< Required start alignment for every region relative to the base; 0 or 1 disables this check. */
} suf2_target_t;

/** @brief One locally provisioned master key used only as an HKDF input. */
typedef struct {
    uint32_t id; /**< Nonzero identifier referenced by encrypted transport blocks. */
    uint8_t key[SUF2_AES_KEY_SIZE]; /**< K_master; the receiver derives a package key and does not use this directly for AES-GCM. */
} suf2_master_key_t;

/**
 * @brief Product-specific validation for an authenticated manifest.
 * @param ctx Opaque product-profile context.
 * @param manifest Parsed, signature-verified manifest.
 * @param target Protected target address window.
 * @return SUF2_OK when the manifest matches this product profile; otherwise
 *         a policy status describing why it is rejected.
 *
 * Called by candidate, install, commit, stored-image, and boot verification
 * after generic policy checks and signature verification. Implementations
 * should be deterministic, bounded, and side-effect free. Use it for local
 * rules such as exact region counts or permitted section maps that are not
 * expressible by @ref suf2_policy_t alone.
 */
typedef suf2_status_t (*suf2_profile_check_fn)(void *ctx, const suf2_manifest_t *manifest,
                                                const suf2_target_t *target);

/**
 * @brief Protected local policy for reception and image verification.
 *
 * The policy and key arrays must remain valid and unchanged while a session or
 * verification call uses them. These values must come from trusted local
 * configuration, not from package input. The target's address window is
 * supplied separately with @ref suf2_target_t. The core accepts any region
 * count from one through @p max_regions; it does not express an exact count or
 * per-region section map. Use @p profile_check to apply stricter local profile
 * rules consistently whenever a manifest is verified.
 */
typedef struct {
    uint8_t product_name[SUF2_PRODUCT_NAME_SIZE]; /**< Fixed-width, zero-padded product name to accept. */
    uint32_t family_id; /**< Target-family identifier to accept. */
    uint32_t max_regions; /**< Region-count upper bound; accepts any count from 1 through this value, up to @ref SUF2_MAX_REGIONS. */
    bool require_encryption; /**< If true, reject plaintext image blocks during reception. */
    const suf2_signing_key_t *keys; /**< Trusted signing keys with unique, nonzero IDs; required when @p key_count is nonzero. */
    size_t key_count; /**< Number of entries in @p keys. */
    const suf2_master_key_t *master_keys; /**< Trusted master keys with unique, nonzero IDs; may be NULL when unused. */
    size_t master_key_count; /**< Number of entries in @p master_keys. */
    suf2_profile_check_fn profile_check; /**< Optional product-specific validator for authenticated manifests. */
    void *profile_ctx; /**< Opaque context passed to @p profile_check. */
} suf2_policy_t;


#ifdef __cplusplus
}
#endif

#endif

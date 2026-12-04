// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_session.h
 * @brief Validate and decrypt individual SUF2 transport blocks.
 *
 * Each call processes one complete block into a caller-owned output buffer.
 * The session retains package crypto state; the receiver handles collection,
 * duplicate tracking, manifest assembly, storage, and final image verification.
 * Returned plaintext is only a candidate until those checks succeed.
 *
 * Rejected matching input latches failure until reset; ignored traffic and
 * invalid arguments leave state unchanged. Use one session per package and
 * externally synchronize calls on the same session.
 *
 * Supply trusted block limits on each call. The key port must expose only
 * bootloader-authorized keys. Destination mapping and collection closure
 * remain bootloader responsibilities.
 */
#ifndef SUF2_SUF2_SESSION_H
#define SUF2_SUF2_SESSION_H

#include "suf2/suf2_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Maximum plaintext content bytes carried by one SUF2 transport block. */
#define SUF2_BLOCK_PLAINTEXT_MAX 432u

/** @brief Private storage size for one package's cryptographic session state. */
#define SUF2_PACKAGE_CRYPTO_SESSION_STORAGE_SIZE 64u

/**
 * @brief Opaque caller-owned crypto state for one package.
 *
 * Initialize with @ref SUF2_PACKAGE_CRYPTO_SESSION_INITIALIZER. Do not access
 * the storage directly.
 */
typedef union {
    uint8_t storage[SUF2_PACKAGE_CRYPTO_SESSION_STORAGE_SIZE]; /**< Private package-key state. */
    uint64_t alignment; /**< Ensures implementation-required alignment. */
    void *pointer_alignment; /**< Ensures pointer alignment on supported targets. */
} suf2_package_crypto_session_t;

/** @brief Initial value for a fresh @ref suf2_package_crypto_session_t. */
#define SUF2_PACKAGE_CRYPTO_SESSION_INITIALIZER { { 0 } }

/**
 * @brief Erase and reset package crypto state.
 * @param session Session to clear.
 *
 * Call before first use unless initialized with
 * @ref SUF2_PACKAGE_CRYPTO_SESSION_INITIALIZER, and after package processing
 * completes or fails.
 */
void suf2_package_crypto_session_clear(suf2_package_crypto_session_t *session);

/** @brief Content-kind discriminator for one processed transport block. */
typedef enum {
    SUF2_BLOCK_KIND_IMAGE = 0, /**< Plaintext content belongs at an image address. */
    SUF2_BLOCK_KIND_MANIFEST = 1, /**< Plaintext content belongs at a manifest offset. */
} suf2_block_kind_t;

/**
 * @brief Metadata returned for one processed block.
 */
typedef struct {
    suf2_block_kind_t kind; /**< Whether the block carries image or manifest content. */
    uint32_t block_no; /**< Zero-based global block index from the transport header. */
    uint32_t num_blocks; /**< Total global block count declared by the package. */
    union {
        uint32_t image_address; /**< Absolute target address; valid for image blocks. */
        uint32_t manifest_offset; /**< Byte offset in the serialized manifest; valid for manifest blocks. */
    } location; /**< Destination metadata selected by @p kind. */
    uint32_t plaintext_length; /**< Number of plaintext bytes written to the caller's output buffer. */
    bool encrypted; /**< Whether the input block used authenticated encryption. */
} suf2_block_metadata_t;

/** @brief Trusted block limits and package policy. */
typedef struct {
    uint32_t family_id; /**< Expected target-family identifier. */
    uint32_t max_blocks; /**< Package block limit; at least two and within receiver capacity. */
    uint32_t max_manifest_size; /**< Valid manifest-size limit through SUF2_MAX_MANIFEST_SIZE. */
    uint32_t image_capacity; /**< Useful image bytes per block; 1 through SUF2_BLOCK_PLAINTEXT_MAX. */
    uint32_t manifest_capacity; /**< Useful manifest bytes per block; 1 through SUF2_BLOCK_PLAINTEXT_MAX. */
    bool require_encryption; /**< Reject plaintext image blocks; manifests may be plaintext. */
} suf2_block_policy_t;

/** @brief Outcome of processing one transport block. */
typedef enum {
    SUF2_SESSION_PROCESS_IGNORED = 0, /**< Not a SUF2 block for the configured family. */
    SUF2_SESSION_PROCESS_READY, /**< Metadata and plaintext output are available. */
    SUF2_SESSION_PROCESS_REJECTED, /**< Matching input failed validation. */
    SUF2_SESSION_INVALID_ARGUMENT, /**< Missing buffers or invalid trusted limits; state unchanged. */
    SUF2_SESSION_INVALID_FORMAT, /**< Noncanonical transport encoding. */
    SUF2_SESSION_OUT_OF_BOUNDS, /**< Block index, content length or range exceeds limits. */
    SUF2_SESSION_INVALID_PADDING, /**< Nonzero bytes after useful content. */
    SUF2_SESSION_PACKAGE_MISMATCH, /**< Package count, family, key ID or salt changed. */
    SUF2_SESSION_ENCRYPTION_REQUIRED, /**< Local policy forbids plaintext image content. */
    SUF2_SESSION_KEY_UNAVAILABLE, /**< Key port cannot supply an authorized package key. */
    SUF2_SESSION_BACKEND_FAILED, /**< Key derivation or cryptographic provider failed. */
    SUF2_SESSION_INVALID_TAG, /**< GCM authentication failed. */
    SUF2_SESSION_FAILED, /**< Context already failed; clear before a new package. */
} suf2_session_result_t;

/**
 * @brief Validate a block and return its plaintext and metadata.
 * @param session Initialized caller-owned package crypto session.
 * @param policy Trusted policy, unchanged while processing the package.
 * @param packet Read-only input of exactly @ref SUF2_BLOCK_SIZE bytes.
 * @param plaintext Output buffer of at least @ref SUF2_BLOCK_PLAINTEXT_MAX bytes.
 * @param metadata Receives block metadata only on @ref SUF2_SESSION_PROCESS_READY.
 * @return IGNORED, READY, or a specific rejection result.
 *
 * Configure the key port before processing and keep its provisioning
 * unchanged. The first encrypted block binds the key ID and salt and attempts
 * derivation once; later mismatches are rejected. Rejected matching input
 * latches failure until the session is cleared. Invalid arguments and ignored
 * traffic do not change state, even after failure.
 *
 * On READY, metadata describes plaintext in @p plaintext. The input is
 * unchanged, allowing the receiver to retain duplicate-check evidence.
 * Encrypted plaintext is returned only after GCM authentication but remains
 * unauthorized until final candidate verification. Check destination and
 * storage bounds before staging it.
 *
 * This function does not track completeness, duplicates, or returned bytes.
 * The receiver must retain required block evidence and verify the complete
 * candidate before install or boot. All pointers are required. Outputs must
 * not overlap each other, the packet, policy, or session, and are unchanged
 * unless READY.
 * Separate sessions may run concurrently if the provider supports it; calls
 * on one session require synchronization. Stop processing after collection
 * closes and clear the session.
 */
suf2_session_result_t suf2_session_process(suf2_package_crypto_session_t *session,
                                           const suf2_block_policy_t *policy,
                                           const uint8_t *packet, uint8_t *plaintext,
                                           suf2_block_metadata_t *metadata);

#ifdef __cplusplus
}
#endif

#endif

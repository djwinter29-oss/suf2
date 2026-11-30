// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_session.h
 * @brief Per-session processing of individual SUF2 transport blocks.
 *
 * This API processes one complete 512-byte block at a time and returns its
 * metadata while writing plaintext into a caller-owned buffer. A caller-owned
 * package crypto session holds the package-key state; the receiver owns
 * collection, duplicate tracking, manifest assembly, and storage. Returned
 * plaintext remains a candidate until final manifest signature and
 * image-digest verification succeeds.
 *
 * Each call returns its own diagnostic result. The context retains package
 * binding and a failure latch: rejected matching input prevents further
 * processing until explicit reset. Ignored traffic and invalid arguments
 * leave that state unchanged. A per-call result does not by itself make
 * processing concurrent-safe. Use one package crypto
 * session per package and separate output buffers. Calls using the same
 * package crypto session must be externally synchronized.
 *
 * Trusted block limits are explicit per-call inputs. The key port provides
 * only bootloader-authorized keys. Destination mapping, collection closure,
 * and complete image authorization remain bootloader responsibilities.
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
 * @brief Caller-owned opaque cryptographic state for one package.
 *
 * Initialize with @ref SUF2_PACKAGE_CRYPTO_SESSION_INITIALIZER and do not
 * inspect or modify the storage.
 */
typedef union {
    uint8_t storage[SUF2_PACKAGE_CRYPTO_SESSION_STORAGE_SIZE]; /**< Private package-key state. */
    uint64_t alignment; /**< Ensures implementation-required alignment. */
    void *pointer_alignment; /**< Ensures pointer alignment on supported targets. */
} suf2_package_crypto_session_t;

/** @brief Initial value for a fresh @ref suf2_package_crypto_session_t. */
#define SUF2_PACKAGE_CRYPTO_SESSION_INITIALIZER { { 0 } }

/**
 * @brief Clear package-specific cryptographic state.
 * @param session Package crypto session to clear.
 *
 * Erases derived package-key state and returns the context to its initial
 * state. Call before first use if the context was not initialized with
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
 * @brief Fixed metadata for one processed transport block.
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

/** @brief Protected limits, unchanged throughout one package. */
typedef struct {
    uint32_t family_id;
    uint32_t max_blocks; /**< At least two; bounded by receiver metadata capacity. */
    uint32_t max_manifest_size; /**< From the smallest manifest through SUF2_MAX_MANIFEST_SIZE. */
    uint32_t image_capacity; /**< Useful-byte capacity, from 1 through SUF2_BLOCK_PLAINTEXT_MAX. */
    uint32_t manifest_capacity; /**< Useful-byte capacity, from 1 through SUF2_BLOCK_PLAINTEXT_MAX. */
    bool require_encryption; /**< Reject plaintext image blocks; manifest plaintext remains allowed. */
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
 * @brief Validate and process one complete transport block.
 * @param session Caller-owned package crypto session initialized with
 *        @ref SUF2_PACKAGE_CRYPTO_SESSION_INITIALIZER.
 * @param policy Non-NULL protected block policy, unchanged during the package.
 * @param packet Pointer to exactly @ref SUF2_BLOCK_SIZE bytes of host-provided
 *        input. The packet is not modified.
 * @param plaintext Caller-owned output buffer of at least
 *        @ref SUF2_BLOCK_PLAINTEXT_MAX bytes.
 * @param metadata Destination for block metadata; written only when the return
 *        value is @ref SUF2_SESSION_PROCESS_READY.
 * @return IGNORED, READY, or a rejection result (all values at least REJECTED).
 *
 * The integration must configure its key-port backend before processing and
 * keep provisioning unchanged while sessions use it. Each context represents
 * one package. On the first
 * encrypted block, the library binds its key ID and salt and derives the
 * package key once. Later encrypted blocks with different values are rejected.
 * Rejection of matching packet input fails this context until it is cleared.
 * Invalid arguments/configuration do not change the context. Ignored traffic
 * never changes it, including when it is failed.
 *
 * On READY, the output metadata describes plaintext written to
 * @p plaintext for either an image block or a manifest fragment. The input
 * packet is not modified, so the receiver can retain it or its identity
 * evidence for duplicate checks. For encrypted blocks, plaintext is written
 * only after GCM authentication succeeds; it remains unauthorized until
 * final candidate verification. Provisioned master keys remain in the
 * key-port backend.
 * Check candidate destination and storage bounds before releasing these
 * bytes to a staging backend; this function does not authorize image addresses.
 *
 * This function does not track collection completeness or duplicates and
 * does not store or cache returned bytes. The receiver must retain the
 * required original-block evidence and perform final candidate verification
 * before installation or boot. @p session, @p packet, @p plaintext, and
 * @p metadata must be non-NULL. Output buffers must not overlap each other,
 * the packet, policy or session. @p metadata and @p plaintext are unchanged
 * unless the result is @ref SUF2_SESSION_PROCESS_READY. Distinct package
 * contexts may be processed concurrently if the configured key provider
 * supports concurrent calls; calls using the same context require external
 * synchronization.
 * Stop calling this API once collection closes, erase the context, and keep
 * the bootloader's failed/closed markers until an explicit local reset.
 */
suf2_session_result_t suf2_session_process(suf2_package_crypto_session_t *session,
                                           const suf2_block_policy_t *policy,
                                           const uint8_t *packet, uint8_t *plaintext,
                                           suf2_block_metadata_t *metadata);

#ifdef __cplusplus
}
#endif

#endif

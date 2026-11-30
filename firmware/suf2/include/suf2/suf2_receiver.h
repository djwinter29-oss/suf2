// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_receiver.h
 * @brief SUF2 block reception and session API.
 */
#ifndef SUF2_RECEIVER_H
#define SUF2_RECEIVER_H

#include "suf2/suf2_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Receiver session (section 8) -------------------------------------- */

/** @brief Lifecycle state of a receiver session. */
typedef enum {
    SUF2_STATE_IDLE = 0, /**< Initialized and waiting for the first matching block. */
    SUF2_STATE_COLLECTING, /**< Accepting blocks for one package. */
    SUF2_STATE_COMPLETE, /**< Every expected block index was received; collection is closed and verification is separate. */
    SUF2_STATE_FAILED, /**< A matching block or verification step failed; no candidate is authorized. */
} suf2_state_t;

/** @brief Outcome of offering a transport sector to a session. */
typedef enum {
    SUF2_SECTOR_IGNORED = 0, /**< Not a matching SUF2 block, or traffic ignored after collection closed. */
    SUF2_SECTOR_STAGED, /**< A new matching block was accepted and processed. */
    SUF2_SECTOR_DUPLICATE, /**< Identical original block repeated; accepted without changing session data. */
    SUF2_SECTOR_REJECTED, /**< Invalid argument or matching block failed; see the optional status output. */
} suf2_sector_result_t;

/**
 * @brief Caller-owned storage for one opaque received-block descriptor.
 *
 * Allocate one entry per supported block in the config's @p blocks array.
 * Do not read or modify the storage bytes.
 */
typedef union {
    uint64_t alignment; /**< Ensures alignment required by the implementation. */
    uint8_t storage[sizeof(uint64_t)]; /**< Private descriptor storage. */
} suf2_block_t;

/**
 * @brief Caller-owned tracking storage and trusted callbacks for a session.
 *
 * The structure is copied by @ref suf2_session_init. Referenced objects and
 * buffers must remain allocated for the session lifetime. The library updates
 * the bitmap, descriptors, and staging image; the caller must not modify or
 * reuse them until the session is reset or discarded. Keep the policy, target
 * and referenced key arrays unchanged while they are in use.
 *
 * Duplicate identity uses authenticated readback: staged image bytes and
 * retained manifest fragments must remain unchanged and readable during
 * collection.
 */
typedef struct {
    const suf2_staging_t *staging; /**< Required plaintext storage callbacks. */
    const suf2_policy_t *policy; /**< Required protected local reception policy. */
    const suf2_target_t *target; /**< Required protected execution address window. */
    uint8_t *bitmap; /**< Required receipt bitmap, one bit per block. */
    uint32_t bitmap_size; /**< Size of @p bitmap in bytes. */
    suf2_block_t *blocks; /**< Required opaque descriptor array, one entry per supported block. */
    uint32_t blocks_capacity; /**< Number of entries in @p blocks. */
} suf2_session_config_t;

/**
 * @brief Caller-owned opaque storage for one receiver session.
 *
 * Allocate this object using its declared type; its required byte capacity is
 * @ref SUF2_SESSION_STORAGE_SIZE. Do not inspect or modify its storage.
 */
typedef union {
    uint64_t alignment; /**< Ensures implementation-required alignment. */
    void *pointer_alignment; /**< Ensures pointer alignment on supported targets. */
    uint8_t storage[SUF2_SESSION_STORAGE_SIZE]; /**< Private receiver state. */
} suf2_session_t;

/** @brief Snapshot of session state and block-reception progress. */
typedef struct {
    suf2_state_t state; /**< Current lifecycle state. */
    suf2_status_t error; /**< Most recently recorded failure, or SUF2_OK. */
    uint32_t received; /**< Number of distinct block indices retained so far. */
    uint32_t num_blocks; /**< Expected total block count; zero before collection starts. */
} suf2_session_info_t;

/**
 * @brief Initialize a receiver session and bind its caller-owned resources.
 * @param s Opaque session storage to initialize.
 * @param cfg Required tracking storage, storage callbacks, local policy, and target.
 * @return SUF2_OK on success, or SUF2_E_ARGUMENT for missing/invalid
 *         resources or capacity for fewer than two blocks.
 *
 * On success the session enters @ref SUF2_STATE_IDLE. The available block
 * count is the minimum capacity of the bitmap and descriptor array. No
 * allocation is performed.
 */
suf2_status_t suf2_session_init(suf2_session_t *s, const suf2_session_config_t *cfg);

/**
 * @brief Discard current reception state and return to idle.
 * @param s Previously initialized session.
 *
 * Retains the bound configuration and caller-owned buffers, clears
 * session-specific data, and returns the state to @ref SUF2_STATE_IDLE.
 * Requires a valid initialized session.
 */
void suf2_session_reset(suf2_session_t *s);

/**
 * @brief Read the current session state and progress.
 * @param s Initialized session.
 * @param info Destination for the progress snapshot.
 * @return SUF2_OK on success, or SUF2_E_ARGUMENT for a NULL pointer or
 *         uninitialized session.
 */
suf2_status_t suf2_session_get_info(const suf2_session_t *s, suf2_session_info_t *info);

/**
 * @brief Borrow the exact manifest after candidate verification succeeds.
 * @param s Complete, successfully verified session.
 * @param manifest Receives a pointer to session-owned manifest bytes.
 * @param length Receives the serialized manifest length in bytes.
 * @return SUF2_OK on success, or SUF2_E_ARGUMENT unless the session is
 *         complete, verified, and has full manifest coverage.
 *
 * The returned pointer remains valid only until the session is reset,
 * reinitialized, or its storage is otherwise reused. The caller must not
 * modify the bytes.
 */
suf2_status_t suf2_session_get_manifest(const suf2_session_t *s, const uint8_t **manifest,
                                        uint32_t *length);

/**
 * @brief Fail a session after a platform-specific check or installation error.
 * @param s Initialized session.
 * @param cause Non-SUF2_OK status describing the downstream failure.
 * @return SUF2_OK when the session is marked failed, or SUF2_E_ARGUMENT for
 *         a NULL/uninitialized session or SUF2_OK cause.
 *
 * Clears the retained package key, marks the session unverified, and prevents
 * the candidate from being treated as verified.
 */
suf2_status_t suf2_session_abort(suf2_session_t *s, suf2_status_t cause);

/**
 * @brief Offer one complete transport block to the receiver session.
 * @param s Initialized session.
 * @param sector Exactly @ref SUF2_BLOCK_SIZE bytes of host-provided input.
 * @param status Optional destination for a detailed status. Set to SUF2_OK
 *        initially and to the failure cause for rejected input when available.
 * @return A @ref suf2_sector_result_t describing whether the block was
 *         ignored, accepted, recognized as a duplicate, or rejected.
 *
 * Non-SUF2 blocks and blocks for another family are ignored. Matching malformed
 * input fails the session. Once all expected indices are received, collection
 * closes; call @ref suf2_verify_candidate before authorizing installation.
 */
suf2_sector_result_t suf2_session_write(suf2_session_t *s, const uint8_t sector[SUF2_BLOCK_SIZE],
                                        suf2_status_t *status);

/**
 * @brief Create a read-only view of the session's staged plaintext image.
 * @param s Initialized session whose storage remains alive during reads.
 * @return A reader whose offsets are relative to the configured target base.
 *         Its callback delegates to the session's staging read callback.
 *
 * The returned reader does not own the session or storage. Read errors are
 * propagated to the verifier as storage failures.
 */
suf2_reader_t suf2_session_staged_image(const suf2_session_t *s);


#ifdef __cplusplus
}
#endif

#endif

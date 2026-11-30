// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_store.h
 * @brief NOR-flash application-slot store API.
 *
 * Reusable application-slot store for NOR flash with 4 KiB erase and 256-byte
 * program units. There is no separate staging area.
 *
 * Two ways to fill the slot:
 *  - Streaming (RP2): suf2_store_sink() is the session staging callback. The
 *    first block invalidates the retained manifest, and each block is
 *    programmed on arrival. A failed transfer leaves the slot unbootable.
 *  - From a verified RAM candidate (ESP32-S3): suf2_store_install() checks the
 *    candidate, invalidates the manifest, copies the regions and commits.
 *
 * Either way, suf2_store_commit() boot-verifies the installed image before it
 * writes the manifest journal and the commit record. Regions must start on a
 * 4 KiB boundary relative to the execution base; sector read-modify-erase-
 * program preserves bytes outside each signed region.
 */
#ifndef SUF2_STORE_H
#define SUF2_STORE_H

#include "suf2/suf2_verification.h"

#ifdef __cplusplus
extern "C" {
#endif

/** @brief NOR-flash erase sector size required by this store, in bytes. */
#define SUF2_STORE_SECTOR_SIZE 4096u

/** @brief NOR-flash program unit required by this store, in bytes. */
#define SUF2_STORE_PAGE_SIZE 256u

/** @brief State reported for the retained manifest and commit record. */
typedef enum {
    SUF2_META_EMPTY = 0, /**< No valid manifest journal is present. */
    SUF2_META_PENDING, /**< Valid manifest journal exists without a matching commit record. */
    SUF2_META_COMMITTED, /**< Manifest journal and commit record identify the same package. */
} suf2_meta_state_t;

/**
 * @brief Flash layout and callbacks.
 *
 * Offsets passed to callbacks are byte offsets from the beginning of the
 * physical flash device. The metadata sector and application slot must be
 * disjoint and satisfy the alignment and capacity requirements checked by
 * @ref suf2_store_init.
 */
typedef struct {
    void *ctx; /**< Opaque value passed unchanged to each flash callback; may be NULL. */
    uint32_t flash_size; /**< Total accessible flash capacity in bytes. */
    uint32_t meta_offset; /**< Start of the reserved metadata erase sector. */
    uint32_t app_offset; /**< Start of the application slot, after the metadata sector. */
    uint32_t slot_size; /**< Application slot capacity in bytes. */

    /**
     * @brief Read bytes from physical flash.
     * @param ctx Opaque flash context configured for this store.
     * @param offset Physical byte offset from the beginning of flash.
     * @param buf Destination for @p len bytes.
     * @param len Number of bytes to read.
     * @return SUF2_OK only if all requested bytes were read; another status
     *         aborts the current store operation.
     */
    suf2_status_t (*read)(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len);

    /**
     * @brief Erase a physical flash range.
     * @param ctx Opaque flash context configured for this store.
     * @param offset Physical byte offset; must be sector-aligned.
     * @param len Number of bytes to erase; must be a multiple of
     *        @ref SUF2_STORE_SECTOR_SIZE.
     * @return SUF2_OK only after the requested range is erased; another status
     *         aborts the current store operation.
     */
    suf2_status_t (*erase)(void *ctx, uint32_t offset, uint32_t len);

    /**
     * @brief Program a physical flash range.
     * @param ctx Opaque flash context configured for this store.
     * @param offset Physical byte offset; must be program-unit aligned.
     * @param data Bytes to program.
     * @param len Number of bytes to program; must be a multiple of
     *        @ref SUF2_STORE_PAGE_SIZE.
     * @return SUF2_OK only after confirming the bytes were programmed;
     *         another status aborts the current store operation.
     */
    suf2_status_t (*program)(void *ctx, uint32_t offset, const uint8_t *data, uint32_t len);

} suf2_store_config_t;

/**
 * @brief Caller-owned state for one serialized NOR-flash layout.
 *
 * Allocate one instance per flash layout and initialize it before use. Do not
 * call operations concurrently on the same instance.
 */
typedef struct {
    suf2_store_config_t cfg; /**< Copy of the validated flash configuration. */
    union {
        uint64_t align; /**< Alignment for page and sector scratch operations. */
        uint8_t bytes[SUF2_STORE_SECTOR_SIZE]; /**< Internal erase-sector scratch buffer. */
    } scratch; /**< Store-owned temporary buffer; do not access directly. */
} suf2_store_t;

/**
 * @brief Validate a flash layout and initialize its store state.
 * @param store Caller-owned store state to initialize.
 * @param cfg Flash layout and callbacks.
 * @return SUF2_OK on success, or SUF2_E_ARGUMENT if a callback is missing or
 *         the layout is misaligned or out of range.
 *
 * Requires 4 KiB-aligned metadata and application offsets and slot size. The
 * metadata sector must precede and not overlap the application slot.
 */
suf2_status_t suf2_store_init(suf2_store_t *store, const suf2_store_config_t *cfg);

/**
 * @brief Create staging callbacks that write directly to the application slot.
 * @param store Initialized store that remains alive while the callbacks are used.
 * @return A staging interface whose begin callback invalidates metadata,
 *         write callback updates plaintext while preserving other bytes in
 *         affected erase sectors, and read callback reads the slot.
 *
 * The returned callbacks do not own @p store.
 */
suf2_staging_t suf2_store_sink(suf2_store_t *store);

/**
 * @brief Create a reader for the installed application slot.
 * @param store Initialized store that remains alive while the reader is used.
 * @return A reader mapping target-relative offsets to the application slot.
 *
 * The returned reader does not own @p store.
 */
suf2_reader_t suf2_store_app_reader(suf2_store_t *store);

/**
 * @brief Read a retained manifest and report its journal/commit state.
 * @param store Initialized store.
 * @param manifest Destination with capacity at least
 *        @ref SUF2_MAX_MANIFEST_SIZE bytes.
 * @param length Receives the serialized manifest length, or zero when metadata
 *        is empty/invalid.
 * @param state Receives @ref SUF2_META_EMPTY, @ref SUF2_META_PENDING, or
 *        @ref SUF2_META_COMMITTED.
 * @return SUF2_OK when metadata was read, including when it is empty or
 *         invalid; otherwise the flash-read or package-ID error.
 *
 * A pending or committed state only describes journal structure and package-ID
 * association. The caller must still verify the manifest and installed image
 * before booting.
 */
suf2_status_t suf2_store_read_meta(suf2_store_t *store, uint8_t manifest[SUF2_MAX_MANIFEST_SIZE],
                                  uint32_t *length, suf2_meta_state_t *state);

/**
 * @brief Verify the installed slot and durably commit its manifest.
 * @param store Initialized store.
 * @param manifest Serialized manifest to retain.
 * @param length Number of bytes in @p manifest; must not exceed
 *        @ref SUF2_MAX_MANIFEST_SIZE.
 * @param policy Protected local policy and trusted keys for boot verification.
 * @param target Protected target address window for boot verification.
 * @return SUF2_OK after verification and commit-record programming; otherwise
 *         a verification, flash, or argument error.
 *
 * Verifies the installed application bytes before writing the manifest journal
 * and commit record. Repeating this operation after interruption re-verifies
 * the installed bytes before committing. A successful return does not replace
 * per-boot verification.
 */
suf2_status_t suf2_store_commit(suf2_store_t *store, const uint8_t *manifest, uint32_t length,
                               const suf2_policy_t *policy, const suf2_target_t *target);

/**
 * @brief Verify and copy a plaintext candidate into the application slot.
 * @param store Initialized store.
 * @param manifest Serialized manifest describing and authorizing the candidate.
 * @param length Number of bytes in @p manifest.
 * @param policy Protected local policy and trusted keys.
 * @param target Protected target address window for region checks and mapping.
 * @param candidate Reader for candidate plaintext at target-relative offsets.
 * @return SUF2_OK after installation and commit, or the verification, storage,
 *         layout, or argument error that stopped the operation.
 *
 * Verifies the candidate and all region-to-slot mappings before the first
 * destructive flash operation, then invalidates metadata, copies its signed
 * regions, verifies the installed bytes, and commits. Region starts must align
 * to the erase-sector size.
 * Failure after copying starts may leave a partially updated slot; this
 * function does not preserve the previous application.
 */
suf2_status_t suf2_store_install(suf2_store_t *store, const uint8_t *manifest, uint32_t length,
                                const suf2_policy_t *policy, const suf2_target_t *target,
                                const suf2_reader_t *candidate);

#ifdef __cplusplus
}
#endif
#endif

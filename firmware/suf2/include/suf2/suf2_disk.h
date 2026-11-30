// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_disk.h
 * @brief Virtual FAT16 update-drive API, independent of the USB stack.
 */
#ifndef SUF2_DISK_H
#define SUF2_DISK_H

#include "suf2/suf2_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Number of 512-byte sectors exposed by the virtual FAT16 volume. */
#define SUF2_DISK_SECTOR_COUNT 64069u

/** @brief Maximum byte capacity of each rendered information or status file. */
#define SUF2_DISK_TEXT_SIZE 4096u

/**
 * @brief Callbacks and context used by a virtual update drive.
 *
 * The configuration is copied by @ref suf2_disk_init. The callback functions
 * and any objects referenced by @p ctx must remain valid for the lifetime of
 * the initialized @ref suf2_disk_t.
 */
typedef struct {
    void *ctx; /**< Opaque value passed unchanged to each callback; may be NULL. */

    /**
     * @brief Render the SUF2INFO.TXT file into a caller-provided buffer.
     * @param ctx Opaque context configured in this callback structure.
     * @param buf Destination buffer with capacity @p size bytes.
     * @param size Capacity of @p buf; never larger than @ref SUF2_DISK_TEXT_SIZE.
     * @return Number of file-content bytes written, excluding any NUL byte.
     *         The result must be less than @p size; a result greater than or
     *         equal to @p size makes the read fail with SUF2_E_ARGUMENT.
     *
     * No NUL terminator is required or included in the virtual file. The
     * callback may be called repeatedly while the host reads directory and
     * file data; it must be safe to call more than once and keep the reported
     * length consistent with the returned content. The host may request
     * directory metadata and file data separately, so keep the file length
     * stable while the host reads it.
     */
    size_t (*info_text)(void *ctx, char *buf, size_t size);

    /**
     * @brief Render the STATUS.TXT file into a caller-provided buffer.
     * @param ctx Opaque context configured in this callback structure.
     * @param buf Destination buffer with capacity @p size bytes.
     * @param size Capacity of @p buf; never larger than @ref SUF2_DISK_TEXT_SIZE.
     * @return Number of file-content bytes written, excluding any NUL byte.
     *         The result must be less than @p size; a result greater than or
     *         equal to @p size makes the read fail with SUF2_E_ARGUMENT.
     *
     * No NUL terminator is required or included in the virtual file. The
     * callback may be called repeatedly while the host reads directory and
     * file data; it must be safe to call more than once and keep the reported
     * length consistent with the returned content. The host may request
     * directory metadata and file data separately, so keep the file length
     * stable while the host reads it.
     */
    size_t (*status_text)(void *ctx, char *buf, size_t size);

    /**
     * @brief Consume one complete host-written SUF2-sized sector.
     * @param ctx Opaque context configured in this callback structure.
     * @param sector Pointer to exactly @ref SUF2_BLOCK_SIZE bytes.
     *
     * Called synchronously after a complete sector has been assembled from
     * writes. The pointer refers to reusable drive storage and is valid only
     * until this callback returns. The callback has no result channel; SUF2
     * receiver acceptance or rejection must be reported separately.
     */
    void (*on_sector)(void *ctx, const uint8_t sector[SUF2_BLOCK_SIZE]);
} suf2_disk_config_t;

/**
 * @brief Caller-owned state for one serialized virtual-drive transport.
 *
 * Initialize with @ref suf2_disk_init before reading or writing. Do not call
 * operations concurrently on the same instance. The structure contains its
 * scratch buffers, so callers allocate it for the full lifetime of the drive.
 * Treat its members as library-owned after initialization.
 */
typedef struct {
    suf2_disk_config_t cfg; /**< Copy of the callbacks and context supplied at initialization. */
    char text[SUF2_DISK_TEXT_SIZE]; /**< Scratch space used while rendering either text file. */
    uint8_t write_buf[SUF2_BLOCK_SIZE]; /**< Assembly buffer for partial host-written sectors. */
    uint8_t sector[SUF2_BLOCK_SIZE]; /**< Scratch space for a sector returned by a read. */
} suf2_disk_t;

/**
 * @brief Configure a virtual FAT16 update drive.
 * @param disk Caller-owned drive state to initialize.
 * @param cfg Callback configuration; all three callbacks must be non-NULL.
 * @return SUF2_OK on success, or SUF2_E_ARGUMENT if an argument or required
 *         callback is NULL.
 *
 * Copies @p cfg and clears the partial-sector write buffer. Must succeed
 * before any call to @ref suf2_disk_read or @ref suf2_disk_write.
 */
suf2_status_t suf2_disk_init(suf2_disk_t *disk, const suf2_disk_config_t *cfg);

/**
 * @brief Read bytes from the generated FAT16 volume.
 * @param disk Initialized drive state.
 * @param lba Logical block address of the first sector in the transfer.
 * @param offset Byte offset from the start of @p lba; the transfer may cross
 *        sector boundaries.
 * @param buffer Destination for @p size bytes. May be NULL only when @p size
 *        is zero.
 * @param size Number of bytes to read.
 * @return SUF2_OK on success, or SUF2_E_ARGUMENT for an invalid range,
 *         overflowing transfer, invalid argument, or text-render callback
 *         result that does not fit its buffer.
 *
 * The requested byte range must fit within the volume of
 * @ref SUF2_DISK_SECTOR_COUNT sectors. The drive synthesizes the FAT16
 * metadata and text-file contents; no filesystem storage is read.
 */
suf2_status_t suf2_disk_read(suf2_disk_t *disk, uint32_t lba, uint32_t offset,
                             uint8_t *buffer, uint32_t size);

/**
 * @brief Forward complete host-written sectors to the SUF2 receiver callback.
 * @param disk Initialized drive state.
 * @param offset Byte offset in the ordered write stream; used to assemble
 *        sector boundaries. SUF2 block identity is carried in the sector,
 *        not in a logical block address.
 * @param buffer Source of @p size bytes. May be NULL only when @p size is zero.
 * @param size Number of bytes to write.
 * @return SUF2_OK when the arguments are valid; otherwise SUF2_E_ARGUMENT
 *         for an invalid argument or overflowing offset.
 *
 * Partial sectors are buffered until all 512 bytes are present. The caller
 * must deliver each sector's bytes in order without gaps; this ordering is not
 * validated by the drive. The transport must not interleave writes from
 * different transfers. One call may invoke the configured `on_sector` callback
 * more than once; incomplete sectors remain buffered for a later call. SUF2
 * receiver rejection is not reflected in this return value because the
 * callback has no result channel.
 */
suf2_status_t suf2_disk_write(suf2_disk_t *disk, uint32_t offset, const uint8_t *buffer, uint32_t size);

#ifdef __cplusplus
}
#endif
#endif

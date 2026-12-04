// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_disk.h
 * @brief Synthesized FAT16 volume read API.
 *
 * The library synthesizes reads; the integration handles host writes through
 * @c suf2_disk_port.h. Advertise the host-facing volume as writable when
 * needed for updates; writes are not persisted by this read API.
 * @c INDEX.HTM links to the project. Text for @c INFO_SUF2.TXT and
 * @c STATUS.TXT is supplied by render callbacks. Define
 * @c SUF2_DISK_INFO_TEXT to replace the information callback with a fixed
 * message of at most 4096 bytes.
 */
#ifndef SUF2_DISK_H
#define SUF2_DISK_H

#include "suf2/suf2_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Number of 512-byte sectors exposed by the virtual FAT16 volume. */
#define SUF2_DISK_SECTOR_COUNT 64069u

/**
 * @brief Text renderers and context for a virtual update drive.
 *
 * The configuration is copied by @ref suf2_disk_init. The callback functions
 * and any objects referenced by @p ctx must remain valid for the lifetime of
 * the initialized @ref suf2_disk_t.
 */
typedef struct {
    void *ctx; /**< Opaque value passed unchanged to each callback; may be NULL. */

    /**
     * @brief Render @c INFO_SUF2.TXT.
     * Ignored, and may be NULL, when @c SUF2_DISK_INFO_TEXT is defined.
     * @param ctx Configured callback context.
     * @param buf Output buffer.
     * @param size Buffer capacity, at most @ref SUF2_DISK_TEXT_SIZE.
     * @return Content length excluding NUL; must be less than @p size.
     *
     * Do not include a NUL terminator. Calls may repeat while the host reads
     * directory metadata and file data; keep the content and length stable
     * throughout that read.
     */
    size_t (*info_text)(void *ctx, char *buf, size_t size);

    /**
     * @brief Render @c STATUS.TXT.
     * @param ctx Configured callback context.
     * @param buf Output buffer.
     * @param size Buffer capacity, at most @ref SUF2_DISK_TEXT_SIZE.
     * @return Content length excluding NUL; must be less than @p size.
     *
     * Do not include a NUL terminator. Calls may repeat while the host reads
     * directory metadata and file data; keep the content and length stable
     * throughout that read.
     */
    size_t (*status_text)(void *ctx, char *buf, size_t size);
} suf2_disk_config_t;

/**
 * @brief Caller-owned state for one virtual drive.
 *
 * Initialize with @ref suf2_disk_init. Operations on one instance must be
 * serialized. Keep it allocated for the drive's lifetime and do not access
 * its members after initialization.
 */
typedef struct {
    suf2_disk_config_t cfg; /**< Copy of the callbacks and context supplied at initialization. */
    char text[SUF2_DISK_TEXT_SIZE]; /**< Scratch space used while rendering either text file. */
    uint8_t sector[SUF2_BLOCK_SIZE]; /**< Scratch space for a sector returned by a read. */
} suf2_disk_t;

/**
 * @brief Initialize a virtual FAT16 drive.
 * @param disk Caller-owned drive state.
 * @param cfg Callback configuration. @c status_text is required; @c info_text
 *        is required unless @c SUF2_DISK_INFO_TEXT is defined.
 * @return SUF2_OK or SUF2_E_ARGUMENT for a missing required argument.
 *
 * Copies @p cfg. Call before @ref suf2_disk_read. Does not configure writes.
 */
suf2_status_t suf2_disk_init(suf2_disk_t *disk, const suf2_disk_config_t *cfg);

/**
 * @brief Read an arbitrary byte range from the virtual volume.
 * @param disk Initialized drive state.
 * @param lba Starting sector address.
 * @param offset Starting byte offset; the read may cross sectors.
 * @param buffer Output buffer; NULL is allowed only when @p size is zero.
 * @param size Number of bytes to read.
 * @return SUF2_OK or SUF2_E_ARGUMENT for an invalid range, argument, or
 *         renderer result.
 *
 * The range must fit within @ref SUF2_DISK_SECTOR_COUNT sectors. FAT metadata
 * and file contents are synthesized; no filesystem storage is read.
 */
suf2_status_t suf2_disk_read(suf2_disk_t *disk, uint32_t lba, uint32_t offset,
                             uint8_t *buffer, uint32_t size);

#ifdef __cplusplus
}
#endif
#endif

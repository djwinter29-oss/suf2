// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_disk_port.h
 * @brief Integration-provided host-write handling for the virtual FAT16 drive.
 *
 * The bootloader implements this operation and calls it from its host-write
 * callback. The portable disk library implements reads only and does not
 * call, implement, or require this symbol for read-only use.
 *
 * Include this contract in the host-write adapter source, not application
 * code. Keep the transport write callback with that adapter.
 */
#ifndef SUF2_DISK_PORT_H
#define SUF2_DISK_PORT_H

#include "suf2/suf2_disk.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Consume host-written bytes using bootloader-owned write state.
 * @param lba Logical block address of the first sector in the transfer.
 * @param offset Byte offset relative to @p lba; may cross sector boundaries.
 * @param buffer Input bytes; may be NULL only when @p size is zero.
 * @param size Number of bytes in this part of the transfer.
 * @return SUF2_OK when transport bytes were consumed, SUF2_E_ARGUMENT for
 *         invalid arguments, out-of-volume ranges, or invalid write ordering,
 *         or another explicit integration failure.
 *
 * The bootloader owns partial-sector storage and feeds only complete
 * SUF2_BLOCK_SIZE-byte sectors to its receiver. Use LBA and offset to avoid
 * combining fragments from different sectors. The example implementations
 * require in-order, non-interleaved fragments; unsupported ordering must be
 * rejected, not silently combined. Serialize calls and reset pending write
 * state when the transport disconnects, ejects, or reports a transfer error.
 *
 * Forward complete sectors without treating their disk LBA as an image
 * address. The receiver ignores unrelated filesystem traffic and applies
 * package authentication separately. Never program host-written filesystem
 * bytes directly into executable storage. Receiver rejection is reported by
 * bootloader status/logging; successful consumption does not authorize
 * installation or imply package acceptance.
 */
suf2_status_t suf2_disk_write(uint32_t lba, uint32_t offset, const uint8_t *buffer, uint32_t size);

#ifdef __cplusplus
}
#endif

#endif

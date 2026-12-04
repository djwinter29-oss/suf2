// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_disk_port.h
 * @brief Integration contract for host writes to the virtual FAT16 drive.
 *
 * The bootloader implements and calls this operation from its host-write
 * callback. The portable disk library only reads and does not require this
 * symbol for read-only use.
 *
 * Include this header in the host-write adapter, not application code.
 */
#ifndef SUF2_DISK_PORT_H
#define SUF2_DISK_PORT_H

#include "suf2/suf2_disk.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Pass a host-write fragment to the bootloader receiver.
 * @param lba Starting sector address.
 * @param offset Byte offset from @p lba; may cross sector boundaries.
 * @param buffer Input bytes; NULL is allowed only when @p size is zero.
 * @param size Number of bytes in this fragment.
 * @return SUF2_OK if consumed, SUF2_E_ARGUMENT for invalid arguments, range,
 *         or ordering, or another integration error.
 *
 * The bootloader buffers fragments and forwards only complete
 * @ref SUF2_BLOCK_SIZE-byte sectors. Preserve sector identity, serialize calls,
 * and reject unsupported ordering. Reset pending data on disconnect, eject, or
 * transfer error. Never treat disk addresses as image addresses or write host
 * data directly to executable storage. Consuming data does not accept or
 * authorize a package.
 */
suf2_status_t suf2_disk_write(uint32_t lba, uint32_t offset, const uint8_t *buffer, uint32_t size);

#ifdef __cplusplus
}
#endif

#endif

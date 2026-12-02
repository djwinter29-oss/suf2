// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
#include <string.h>

#include "usb/msc.h"
#include "tusb.h"
#include "port/suf2_disk_port.h"

static void (*on_sector)(const uint8_t *sector);
static uint8_t write_buf[SUF2_BLOCK_SIZE];
static uint32_t write_used;
static uint32_t write_lba;

int32_t tud_msc_write10_cb(uint8_t lun, uint32_t lba, uint32_t offset, uint8_t *buffer, uint32_t size)
{
    if (suf2_disk_write(lba, offset, buffer, size) == SUF2_OK) return (int32_t)size;
    tud_msc_set_sense(lun, SCSI_SENSE_ILLEGAL_REQUEST, 0x24, 0x00);
    return -1;
}

void boot_disk_write_reset(void)
{
    write_used = 0;
}

void boot_disk_write_init(void (*receive)(const uint8_t *sector))
{
    on_sector = receive;
    boot_disk_write_reset();
}

suf2_status_t suf2_disk_write(uint32_t lba, uint32_t offset, const uint8_t *buffer, uint32_t size)
{
    if (!on_sector || (!buffer && size) || offset > UINT32_MAX - size || lba >= SUF2_DISK_SECTOR_COUNT ||
        (uint64_t)offset + size > (uint64_t)(SUF2_DISK_SECTOR_COUNT - lba) * SUF2_BLOCK_SIZE) {
        write_used = 0;
        return SUF2_E_ARGUMENT;
    }
    for (uint32_t done = 0; done < size;) {
        uint32_t pos = offset + done;
        uint32_t in = pos % SUF2_BLOCK_SIZE;
        uint32_t sector_lba = lba + pos / SUF2_BLOCK_SIZE;
        if (in != write_used || (write_used && sector_lba != write_lba)) {
            write_used = 0;
            return SUF2_E_ARGUMENT;
        }
        write_lba = sector_lba;
        uint32_t n = SUF2_BLOCK_SIZE - in < size - done ? SUF2_BLOCK_SIZE - in : size - done;
        memcpy(write_buf + in, buffer + done, n);
        done += n;
        write_used += n;
        if (write_used == SUF2_BLOCK_SIZE) {
            write_used = 0;
            on_sector(write_buf);
        }
    }
    return SUF2_OK;
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_disk.c
 * @brief Virtual FAT16 update-drive implementation.
 *
 * A FAT16 read view built on the fly, holding information, status and a project
 * link. Host writes and receiver dispatch belong to the bootloader integration.
 */
#include <string.h>

#include "suf2/suf2_disk.h"

/** @brief Sector size used by the virtual volume. */
#define SECTOR_SIZE 512u
/** @brief Sectors stored in each FAT cluster. */
#define SECTORS_PER_CLUSTER 8u
/** @brief Data-cluster count chosen for a FAT16 volume. */
#define CLUSTERS 8000u
/** @brief Reserved sectors before the FAT tables. */
#define RESERVED_SECTORS 1u
/** @brief Number of redundant FAT tables. */
#define FAT_COUNT 2u
/** @brief Sectors occupied by each FAT table. */
#define FAT_SECTORS 32u
/** @brief Fixed number of root-directory entries. */
#define ROOT_ENTRIES 64u
/** @brief Number of sectors in the fixed-size root directory. */
#define ROOT_SECTORS (ROOT_ENTRIES * 32u / SECTOR_SIZE)
/** @brief First FAT sector LBA. */
#define FAT_LBA RESERVED_SECTORS
/** @brief First root-directory sector LBA. */
#define ROOT_LBA (FAT_LBA + FAT_COUNT * FAT_SECTORS)
/** @brief First data sector LBA. */
#define DATA_LBA (ROOT_LBA + ROOT_SECTORS)
/** @brief Exclusive end of the virtual volume in sectors. */
#define TOTAL_SECTORS (DATA_LBA + CLUSTERS * SECTORS_PER_CLUSTER)

_Static_assert((CLUSTERS + 2u) * 2u <= FAT_SECTORS * SECTOR_SIZE, "FAT too small");
_Static_assert(TOTAL_SECTORS < 0x10000u, "use the 16-bit sector count");
_Static_assert(TOTAL_SECTORS == SUF2_DISK_SECTOR_COUNT, "disk capacity mismatch");

/** @brief Fixed DOS date for synthetic directory entries, not the package timestamp. */
#define FAT_DATE ((uint16_t)(((2025u - 1980u) << 9) | (1u << 5) | 1u))

/** @brief Short FAT names; the information file also has a long-name entry. */
static const char files[][11] = {"INFO_S~1TXT", "STATUS  TXT", "INDEX   HTM"};
/** @brief Number of files exposed in the root directory. */
#define FILE_COUNT (sizeof files / sizeof files[0])

/** @brief Project redirect with a clickable fallback for browsers. */
static const char index_html[] =
    "<!doctype html>\r\n"
    "<html><head><meta charset=\"utf-8\"><title>SUF2</title>\r\n"
    "<meta http-equiv=\"refresh\" content=\"0;url=https://github.com/djwinter29-oss/suf2\">\r\n"
    "</head><body><a href=\"https://github.com/djwinter29-oss/suf2\">"
    "SUF2 project on GitHub</a></body></html>\r\n";

_Static_assert(sizeof index_html - 1 <= SECTORS_PER_CLUSTER * SECTOR_SIZE,
               "project link exceeds its FAT cluster");

#ifdef SUF2_DISK_INFO_TEXT
static const char info_text[] = SUF2_DISK_INFO_TEXT;
_Static_assert(sizeof info_text - 1 <= SECTORS_PER_CLUSTER * SECTOR_SIZE,
               "SUF2_DISK_INFO_TEXT exceeds its FAT cluster");
#endif

/**
 * @brief Encode a 16-bit value in little-endian order.
 * @param p Destination with room for two bytes.
 * @param v Value to encode.
 */
static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

/**
 * @brief Render the virtual volume's boot sector.
 * @param s Destination for one zero-initialized sector.
 */
static void boot_sector(uint8_t *s)
{
    /** @brief Boot-sector jump instruction and OEM identifier. */
    static const uint8_t head[] = {0xEB, 0x3C, 0x90, 'M', 'S', 'W', 'I', 'N', '4', '.', '1'};
    memcpy(s, head, sizeof head);
    put16(s + 11, SECTOR_SIZE);
    s[13] = SECTORS_PER_CLUSTER;
    put16(s + 14, RESERVED_SECTORS);
    s[16] = FAT_COUNT;
    put16(s + 17, ROOT_ENTRIES);
    put16(s + 19, TOTAL_SECTORS);
    s[21] = 0xF8;
    put16(s + 22, FAT_SECTORS);
    put16(s + 24, 1);  /* sectors per track */
    put16(s + 26, 1);  /* heads */
    s[36] = 0x80;      /* drive number */
    s[38] = 0x29;      /* extended boot signature */
    memcpy(s + 39, "\x32\x46\x55\x53", 4); /* volume serial */
    memcpy(s + 43, "SUF2BOOT   ", 11);
    memcpy(s + 54, "FAT16   ", 8);
    s[510] = 0x55;
    s[511] = 0xAA;
}

/**
 * @brief Render one sector of a FAT table.
 * @param index Sector index within a FAT table.
 * @param s Destination for one zero-initialized sector.
 */
static void fat_sector(uint32_t index, uint8_t *s)
{
    if (index != 0) return;
    put16(s + 0, 0xFFF8); /* media descriptor */
    put16(s + 2, 0xFFFF);
    for (uint32_t i = 0; i < FILE_COUNT; i++) put16(s + 4 + 2 * i, 0xFFFF); /* one cluster each */
}

/**
 * @brief Obtain static content or render one configured text file.
 * @param disk Initialized virtual disk.
 * @param file Zero-based index into @c files; the caller ensures it is below FILE_COUNT.
 * @param content Receives the readable file bytes.
 * @param len Receives the number of file bytes.
 * @return SUF2_OK, or SUF2_E_ARGUMENT if a renderer exceeds its scratch capacity.
 */
static suf2_status_t file_content(suf2_disk_t *disk, uint32_t file,
                                  const char **content, size_t *len)
{
#ifdef SUF2_DISK_INFO_TEXT
    if (file == 0) {
        *content = info_text;
        *len = sizeof info_text - 1;
        return SUF2_OK;
    }
#endif
    if (file == 2) {
        *content = index_html;
        *len = sizeof index_html - 1;
        return SUF2_OK;
    }
    *content = disk->text;
    *len = file == 0 ? disk->cfg.info_text(disk->cfg.ctx, disk->text, sizeof disk->text) :
                      disk->cfg.status_text(disk->cfg.ctx, disk->text, sizeof disk->text);
    return *len < sizeof disk->text ? SUF2_OK : SUF2_E_ARGUMENT;
}

/**
 * @brief Emit the single VFAT entry for INFO_SUF2.TXT and its short-name checksum.
 * @param e Zero-initialized directory entry preceding the information file.
 */
static void info_name_entry(uint8_t *e)
{
    static const char name[] = "INFO_SUF2.TXT";
    static const uint8_t offsets[] = {1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30};
    uint8_t checksum = 0;
    for (unsigned i = 0; i < sizeof files[0]; i++)
        checksum = (uint8_t)((checksum >> 1) | (checksum << 7)) + (uint8_t)files[0][i];
    e[0] = 0x41;
    e[11] = 0x0f;
    e[13] = checksum;
    for (unsigned i = 0; i < sizeof name - 1; i++) put16(e + offsets[i], (uint8_t)name[i]);
}

/**
 * @brief Render one root-directory sector and refresh file metadata.
 * @param disk Initialized virtual disk and text-render scratch state.
 * @param index Sector index within the root directory.
 * @param s Destination for one zero-initialized sector.
 * @return SUF2_OK on success or the text-renderer error.
 */
static suf2_status_t root_sector(suf2_disk_t *disk, uint32_t index, uint8_t *s)
{
    if (index != 0) return SUF2_OK;
    memcpy(s, "SUF2BOOT   ", 11);
    s[11] = 0x08; /* volume label */
    put16(s + 24, FAT_DATE);
    info_name_entry(s + 32);
    for (uint32_t i = 0; i < FILE_COUNT; i++) {
        uint8_t *e = s + 32 * (2 + i);
        const char *content;
        size_t len;
        suf2_status_t st = file_content(disk, i, &content, &len);
        if (st != SUF2_OK) return st;
        memcpy(e, files[i], 11);
        e[11] = 0x01;
        put16(e + 16, FAT_DATE);
        put16(e + 18, FAT_DATE);
        put16(e + 24, FAT_DATE);
        put16(e + 26, (uint16_t)(2 + i));
        for (unsigned j = 0; j < 4; j++) e[28 + j] = (uint8_t)(len >> (8 * j));
    }
    return SUF2_OK;
}

/**
 * @brief Render one sector from a text file's cluster.
 * @param disk Initialized virtual disk and text-render scratch state.
 * @param index Sector index relative to the data area.
 * @param s Destination for one zero-initialized sector.
 * @return SUF2_OK on success or the text-renderer error.
 */
static suf2_status_t data_sector(suf2_disk_t *disk, uint32_t index, uint8_t *s)
{
    uint32_t cluster = index / SECTORS_PER_CLUSTER;
    uint32_t within = (index % SECTORS_PER_CLUSTER) * SECTOR_SIZE;
    if (cluster >= FILE_COUNT) return SUF2_OK;
    const char *content;
    size_t len;
    suf2_status_t st = file_content(disk, cluster, &content, &len);
    if (st != SUF2_OK) return st;
    if (within < len) memcpy(s, content + within, len - within < SECTOR_SIZE ? len - within : SECTOR_SIZE);
    return SUF2_OK;
}

/**
 * @brief Render a complete volume sector selected by its logical block address.
 * @param disk Initialized virtual disk.
 * @param lba Logical block address within the virtual volume.
 * @param s Destination for one sector.
 * @return SUF2_OK on success or a configured text-renderer error.
 */
static suf2_status_t render_sector(suf2_disk_t *disk, uint32_t lba, uint8_t *s)
{
    memset(s, 0, SECTOR_SIZE);
    if (lba == 0) boot_sector(s);
    else if (lba < ROOT_LBA) fat_sector((lba - FAT_LBA) % FAT_SECTORS, s);
    else if (lba < DATA_LBA) return root_sector(disk, lba - ROOT_LBA, s);
    else if (lba < TOTAL_SECTORS) return data_sector(disk, lba - DATA_LBA, s);
    return SUF2_OK;
}

/**
 * @brief Bind validated text-render callbacks.
 * @param disk Caller-owned virtual-disk state.
 * @param cfg Information and status text renderers.
 * @return SUF2_OK on success; SUF2_E_ARGUMENT for missing required pointers.
 */
suf2_status_t suf2_disk_init(suf2_disk_t *disk, const suf2_disk_config_t *cfg)
{
    if (!disk || !cfg || !cfg->status_text) return SUF2_E_ARGUMENT;
#ifndef SUF2_DISK_INFO_TEXT
    if (!cfg->info_text) return SUF2_E_ARGUMENT;
#endif
    disk->cfg = *cfg;
    return SUF2_OK;
}

/**
 * @brief Read an arbitrary byte range from the synthesized FAT16 volume.
 * @param disk Initialized virtual disk.
 * @param lba Starting logical block address.
 * @param offset Starting byte offset from @p lba; may span multiple sectors.
 * @param buffer Destination for @p size bytes; may be NULL only for a zero-length read.
 * @param size Number of bytes to read; the complete range must remain within
 *        the virtual volume.
 * @return SUF2_OK on success, SUF2_E_ARGUMENT for an invalid range, or a
 *         text-renderer error.
 *
 * Reads use and modify the disk's scratch buffers; the caller serializes access.
 * A renderer failure may leave earlier sectors of the transfer in @p buffer.
 */
suf2_status_t suf2_disk_read(suf2_disk_t *disk, uint32_t lba, uint32_t offset,
                             uint8_t *buffer, uint32_t size)
{
    if (!disk || (!buffer && size) || offset > UINT32_MAX - size ||
        lba >= TOTAL_SECTORS || (uint64_t)offset + size > (uint64_t)(TOTAL_SECTORS - lba) * SECTOR_SIZE)
        return SUF2_E_ARGUMENT;
    for (uint32_t done = 0; done < size;) {
        uint32_t pos = offset + done;
        uint32_t in = pos % SECTOR_SIZE;
        uint32_t n = SECTOR_SIZE - in < size - done ? SECTOR_SIZE - in : size - done;
        suf2_status_t st = render_sector(disk, lba + pos / SECTOR_SIZE, disk->sector);
        if (st != SUF2_OK) return st;
        memcpy(buffer + done, disk->sector + in, n);
        done += n;
    }
    return SUF2_OK;
}

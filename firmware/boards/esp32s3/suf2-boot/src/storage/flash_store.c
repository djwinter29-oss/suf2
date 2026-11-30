// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

#include "flash_store.h"

#include <string.h>

#include "suf2_board_config.h"

#ifdef BOOTLOADER_BUILD
#include "bootloader_flash_priv.h"
#else
#include "esp_flash.h"
#endif

#define SECTOR BOOT_STORE_SECTOR_SIZE
#define PAGE BOOT_STORE_PAGE_SIZE
#define JOURNAL_MAGIC 0x4C4A3253u
#define COMMIT_MAGIC 0x4B4F3253u
#define JOURNAL_VERSION 2u
#define JOURNAL_END (12u + SUF2_MAX_MANIFEST_SIZE)
#define JOURNAL_SIZE (JOURNAL_END + 4u)
#define JOURNAL_PROGRAM_SIZE ((JOURNAL_SIZE + PAGE - 1u) / PAGE * PAGE)
#define COMMIT_OFFSET (SECTOR - PAGE)
#define COMMIT_SIZE (4u + 16u + 4u)

_Static_assert(JOURNAL_PROGRAM_SIZE <= COMMIT_OFFSET, "journal must not reach the commit page");
_Static_assert(SUF2_META_OFFSET % SECTOR == 0 && SUF2_APP_OFFSET % SECTOR == 0 &&
               SUF2_SLOT_SIZE >= SECTOR && SUF2_SLOT_SIZE % SECTOR == 0, "invalid flash alignment");
_Static_assert(SUF2_RECOVERY_OFFSET + SUF2_RECOVERY_SIZE <= SUF2_META_OFFSET &&
               SUF2_META_OFFSET + SECTOR <= SUF2_APP_OFFSET &&
               SUF2_APP_OFFSET <= SUF2_FLASH_SIZE &&
               SUF2_SLOT_SIZE <= SUF2_FLASH_SIZE - SUF2_APP_OFFSET, "invalid flash layout");

static bool within(uint32_t offset, uint32_t len, uint32_t start, uint32_t size)
{
    return offset >= start && len <= size && offset - start <= size - len;
}

static suf2_status_t read_flash(uint32_t offset, uint8_t *buf, uint32_t len)
{
    if (!within(offset, len, 0, SUF2_FLASH_SIZE)) return SUF2_E_STORAGE;
#ifdef BOOTLOADER_BUILD
    /* ROM reads require aligned addresses, buffers and lengths. */
    uint32_t words[64];
    while (len) {
        uint32_t in = offset % 4u;
        uint32_t n = len < sizeof words - in ? len : sizeof words - in;
        uint32_t aligned = (in + n + 3u) & ~3u;
        if (bootloader_flash_read(offset - in, words, aligned, false) != ESP_OK) return SUF2_E_STORAGE;
        memcpy(buf, (uint8_t *)words + in, n);
        buf += n; offset += n; len -= n;
    }
    return SUF2_OK;
#else
    return esp_flash_read(NULL, buf, offset, len) == ESP_OK ? SUF2_OK : SUF2_E_STORAGE;
#endif
}

static suf2_status_t app_read(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len)
{
    (void)ctx;
    if (!within(offset, len, 0, SUF2_SLOT_SIZE)) return SUF2_E_STORAGE;
    return read_flash(SUF2_APP_OFFSET + offset, buf, len);
}

boot_reader_t flash_store_app_reader(void)
{
    return (boot_reader_t){.read = app_read};
}

suf2_status_t flash_store_read_meta(uint8_t manifest[SUF2_MAX_MANIFEST_SIZE], uint32_t *length,
                                    meta_state_t *state)
{
    uint8_t j[JOURNAL_SIZE], c[COMMIT_SIZE], id[16];
    if (!manifest || !length || !state) return SUF2_E_ARGUMENT;
    *state = META_EMPTY;
    *length = 0;
    suf2_status_t st = read_flash(SUF2_META_OFFSET, j, sizeof j);
    if (st != SUF2_OK) return st;
    uint32_t m = boot_internal_rd32(j + 8);
    if (boot_internal_rd32(j) != JOURNAL_MAGIC || boot_internal_rd32(j + 4) != JOURNAL_VERSION ||
        boot_internal_rd32(j + JOURNAL_END) != ~JOURNAL_MAGIC ||
        m < SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE || m > SUF2_MAX_MANIFEST_SIZE)
        return SUF2_OK;
    memcpy(manifest, j + 12, m);
    *length = m;
    *state = META_PENDING;
    st = read_flash(SUF2_META_OFFSET + COMMIT_OFFSET, c, sizeof c);
    if (st != SUF2_OK) return st;
    if (boot_internal_rd32(c) != COMMIT_MAGIC || boot_internal_rd32(c + 20) != ~COMMIT_MAGIC) return SUF2_OK;
    if ((st = boot_package_id(manifest, m, id)) != SUF2_OK) return st;
    if (memcmp(id, c + 4, 16) == 0) *state = META_COMMITTED;
    return SUF2_OK;
}

#ifndef BOOTLOADER_BUILD
static _Alignas(uint64_t) uint8_t scratch[SECTOR];

static bool writable(uint32_t offset, uint32_t len)
{
    return within(offset, len, SUF2_META_OFFSET, SECTOR) ||
           within(offset, len, SUF2_APP_OFFSET, SUF2_SLOT_SIZE);
}

static suf2_status_t erase_flash(uint32_t offset, uint32_t len)
{
    if (!writable(offset, len) || offset % SECTOR || len % SECTOR) return SUF2_E_STORAGE;
    return esp_flash_erase_region(NULL, offset, len) == ESP_OK ? SUF2_OK : SUF2_E_STORAGE;
}

static suf2_status_t program_flash(uint32_t offset, const uint8_t *data, uint32_t len)
{
    if (!writable(offset, len) || offset % PAGE || len % PAGE) return SUF2_E_STORAGE;
    uint32_t words[PAGE / 4];
    uint8_t check[PAGE];
    for (uint32_t off = 0; off < len; off += PAGE) {
        memcpy(words, data + off, sizeof words);
        if (esp_flash_write(NULL, words, offset + off, sizeof words) != ESP_OK ||
            read_flash(offset + off, check, sizeof check) != SUF2_OK ||
            memcmp(check, words, sizeof check) != 0) return SUF2_E_STORAGE;
    }
    return SUF2_OK;
}

static suf2_status_t write_journal(const uint8_t *manifest, uint32_t length)
{
    uint8_t id[16];
    suf2_status_t st = boot_package_id(manifest, length, id);
    if (st != SUF2_OK) return st;

    memset(scratch, 0xff, JOURNAL_PROGRAM_SIZE);
    boot_internal_wr32(scratch, JOURNAL_MAGIC);
    boot_internal_wr32(scratch + 4, JOURNAL_VERSION);
    boot_internal_wr32(scratch + 8, length);
    memcpy(scratch + 12, manifest, length);
    boot_internal_wr32(scratch + JOURNAL_END, ~JOURNAL_MAGIC);
    if ((st = erase_flash(SUF2_META_OFFSET, SECTOR)) != SUF2_OK) return st;
    if ((st = program_flash(SUF2_META_OFFSET, scratch, JOURNAL_PROGRAM_SIZE)) != SUF2_OK) return st;

    memset(scratch, 0xff, PAGE);
    boot_internal_wr32(scratch, COMMIT_MAGIC);
    memcpy(scratch + 4, id, 16);
    boot_internal_wr32(scratch + 20, ~COMMIT_MAGIC);
    st = program_flash(SUF2_META_OFFSET + COMMIT_OFFSET, scratch, PAGE);
    memset(scratch, 0, sizeof scratch);
    return st;
}

suf2_status_t flash_store_commit(const uint8_t *manifest, uint32_t length, const boot_policy_t *policy,
                                 const boot_target_t *target)
{
    if (!manifest || !policy || !target || length > SUF2_MAX_MANIFEST_SIZE) return SUF2_E_ARGUMENT;
    boot_reader_t installed = flash_store_app_reader();
    suf2_status_t st = boot_verify_image(manifest, length, policy, target, &installed, NULL);
    return st == SUF2_OK ? write_journal(manifest, length) : st;
}

suf2_status_t flash_store_finish(boot_session_t *session)
{
    if (!session) return SUF2_E_ARGUMENT;
    boot_manifest_t info;
    suf2_status_t st = boot_verify_candidate(session, &info);
    if (st != SUF2_OK) return st;
    uint32_t length = boot_region_length(&info, 0);
    if (length > SUF2_SLOT_SIZE ||
        ((uint64_t)length + SECTOR - 1u) / SECTOR * SECTOR > SUF2_SLOT_SIZE)
        return SUF2_E_POLICY_SIZE;
    const boot_staging_t *candidate = session->cfg.staging;
    if ((st = erase_flash(SUF2_META_OFFSET, SECTOR)) != SUF2_OK) return st;
    for (uint32_t off = 0; off < length; off += SECTOR) {
        uint32_t n = length - off < SECTOR ? length - off : SECTOR;
        /* Preserve bytes after the signed image in the final erase sector. */
        st = read_flash(SUF2_APP_OFFSET + off, scratch, SECTOR);
        if (st != SUF2_OK) return st;
        st = candidate->read(candidate->ctx, off, scratch, n);
        if (st != SUF2_OK) return SUF2_E_STORAGE;
        if ((st = erase_flash(SUF2_APP_OFFSET + off, SECTOR)) != SUF2_OK) return st;
        if ((st = program_flash(SUF2_APP_OFFSET + off, scratch, SECTOR)) != SUF2_OK) return st;
    }
    boot_reader_t installed = flash_store_app_reader();
    st = boot_internal_verify_regions(&info, session->cfg.target, &installed);
    return st == SUF2_OK ? write_journal(session->manifest, session->manifest_length) : st;
}
#endif

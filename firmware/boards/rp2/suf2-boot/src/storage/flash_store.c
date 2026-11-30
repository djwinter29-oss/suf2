// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

#include "flash_store.h"

#include <string.h>

#include "hardware/flash.h"
#include "hardware/sync.h"
#include "update/image_verify.h"
#include "pico/platform.h"
#include "suf2_board_config.h"
#include "update/internal.h"

_Static_assert(FLASH_SECTOR_SIZE == BOOT_STORE_SECTOR_SIZE, "unsupported flash erase unit");
_Static_assert(FLASH_PAGE_SIZE == BOOT_STORE_PAGE_SIZE, "unsupported flash program unit");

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
_Static_assert(SUF2_META_OFFSET <= SUF2_FLASH_SIZE && SECTOR <= SUF2_FLASH_SIZE - SUF2_META_OFFSET &&
               SUF2_APP_OFFSET >= SUF2_META_OFFSET + SECTOR && SUF2_APP_OFFSET <= SUF2_FLASH_SIZE &&
               SUF2_SLOT_SIZE <= SUF2_FLASH_SIZE - SUF2_APP_OFFSET, "invalid flash layout");

static _Alignas(uint64_t) uint8_t scratch[SECTOR];

static const uint8_t *xip(uint32_t offset)
{
    return (const uint8_t *)(XIP_BASE + offset);
}

static bool writable(uint32_t offset, uint32_t len)
{
    return offset >= SUF2_META_OFFSET && len <= SUF2_FLASH_SIZE && offset <= SUF2_FLASH_SIZE - len;
}

static suf2_status_t erase_flash(uint32_t offset, uint32_t len)
{
    if (!writable(offset, len) || offset % FLASH_SECTOR_SIZE || len % FLASH_SECTOR_SIZE)
        return SUF2_E_STORAGE;
    uint32_t irq = save_and_disable_interrupts();
    flash_range_erase(offset, len);
    restore_interrupts(irq);
    return SUF2_OK;
}

static suf2_status_t program_flash(uint32_t offset, const uint8_t *data, uint32_t len)
{
    if (!writable(offset, len) || offset % FLASH_PAGE_SIZE || len % FLASH_PAGE_SIZE)
        return SUF2_E_STORAGE;
    uint32_t irq = save_and_disable_interrupts();
    flash_range_program(offset, data, len);
    restore_interrupts(irq);
    return memcmp(xip(offset), data, len) == 0 ? SUF2_OK : SUF2_E_STORAGE;
}

static suf2_status_t app_read(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len)
{
    (void)ctx;
    if (len > SUF2_SLOT_SIZE || offset > SUF2_SLOT_SIZE - len) return SUF2_E_STORAGE;
    memcpy(buf, xip(SUF2_APP_OFFSET + offset), len);
    return SUF2_OK;
}

boot_reader_t flash_store_app_reader(void)
{
    return (boot_reader_t){.read = app_read};
}

static suf2_status_t sink_begin(void *ctx)
{
    (void)ctx;
    return erase_flash(SUF2_META_OFFSET, SECTOR);
}

static suf2_status_t update_sector(uint32_t slot_sector, uint32_t in_sector,
                                    const uint8_t *data, uint32_t len)
{
    if (slot_sector % SECTOR || slot_sector > SUF2_SLOT_SIZE - SECTOR ||
        in_sector >= SECTOR || !len || len > SECTOR - in_sector || !data)
        return SUF2_E_STORAGE;

    uint32_t physical = SUF2_APP_OFFSET + slot_sector;
    memcpy(scratch, xip(physical), SECTOR);
    bool erase_required = false;
    for (uint32_t i = 0; i < len; i++) {
        if ((scratch[in_sector + i] & data[i]) != data[i]) erase_required = true;
    }
    memcpy(scratch + in_sector, data, len);

    uint32_t first_page = in_sector / PAGE * PAGE;
    uint32_t end_page = (in_sector + len + PAGE - 1u) / PAGE * PAGE;
    if (erase_required) {
        suf2_status_t st = erase_flash(physical, SECTOR);
        if (st != SUF2_OK) return st;
        first_page = 0;
        end_page = SECTOR;
    }
    for (uint32_t page = first_page; page < end_page; page += PAGE) {
        suf2_status_t st = program_flash(physical + page, scratch + page, PAGE);
        if (st != SUF2_OK) return st;
    }
    return SUF2_OK;
}

static suf2_status_t sink_write(void *ctx, uint32_t offset, const uint8_t *data, uint32_t len)
{
    (void)ctx;
    if (!data || !len || len > SUF2_SLOT_SIZE || offset > SUF2_SLOT_SIZE - len)
        return SUF2_E_STORAGE;
    for (uint32_t done = 0; done < len;) {
        uint32_t pos = offset + done;
        uint32_t sector = pos / SECTOR * SECTOR;
        uint32_t in_sector = pos - sector;
        uint32_t n = SECTOR - in_sector < len - done ? SECTOR - in_sector : len - done;
        suf2_status_t st = update_sector(sector, in_sector, data + done, n);
        if (st != SUF2_OK) return st;
        done += n;
    }
    return SUF2_OK;
}

const boot_staging_t flash_staging = {.begin = sink_begin, .write = sink_write, .read = app_read};

suf2_status_t flash_store_read_meta(uint8_t manifest[SUF2_MAX_MANIFEST_SIZE], uint32_t *length,
                                    meta_state_t *state)
{
    uint8_t j[JOURNAL_SIZE], c[COMMIT_SIZE], id[16];
    if (!manifest || !length || !state) return SUF2_E_ARGUMENT;
    *state = META_EMPTY;
    *length = 0;
    memcpy(j, xip(SUF2_META_OFFSET), sizeof j);
    uint32_t m = boot_internal_rd32(j + 8);
    if (boot_internal_rd32(j) != JOURNAL_MAGIC || boot_internal_rd32(j + 4) != JOURNAL_VERSION ||
        boot_internal_rd32(j + JOURNAL_END) != ~JOURNAL_MAGIC ||
        m < SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE || m > SUF2_MAX_MANIFEST_SIZE)
        return SUF2_OK;
    memcpy(manifest, j + 12, m);
    *length = m;
    *state = META_PENDING;
    memcpy(c, xip(SUF2_META_OFFSET + COMMIT_OFFSET), sizeof c);
    if (boot_internal_rd32(c) != COMMIT_MAGIC || boot_internal_rd32(c + 20) != ~COMMIT_MAGIC) return SUF2_OK;
    suf2_status_t st = boot_package_id(manifest, m, id);
    if (st != SUF2_OK) return st;
    if (memcmp(id, c + 4, 16) == 0) *state = META_COMMITTED;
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
    if (!session || session->cfg.staging != &flash_staging) return SUF2_E_ARGUMENT;
    boot_manifest_t info;
    suf2_status_t st = boot_verify_candidate(session, &info);
    if (st != SUF2_OK) return st;
    boot_reader_t installed = flash_store_app_reader();
    st = boot_internal_verify_regions(&info, session->cfg.target, &installed);
    return st == SUF2_OK ? write_journal(session->manifest, session->manifest_length) : st;
}

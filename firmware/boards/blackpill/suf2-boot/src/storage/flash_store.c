// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/*
 * STM32F411 128 KiB sectors: data is erased lazily and programmed by word.
 * The package profile aligns each region to a sector, avoiding a large RAM
 * sector cache on this 128 KiB SRAM device.
 */
#include "flash_store.h"

#include <string.h>

#include "stm32f4xx.h"
#include "suf2_board_config.h"
#include "update/image_verify.h"
#include "update/internal.h"

#define SECTOR 0x20000u
#define WORD 4u
#define JOURNAL_MAGIC 0x4C4A3253u
#define COMMIT_MAGIC 0x4B4F3253u
#define JOURNAL_VERSION 2u
#define JOURNAL_END (12u + SUF2_MAX_MANIFEST_SIZE)
#define JOURNAL_SIZE (JOURNAL_END + 4u)
#define JOURNAL_PROGRAM_SIZE ((JOURNAL_SIZE + WORD - 1u) / WORD * WORD)
#define COMMIT_SIZE (4u + 16u + 4u)
#define COMMIT_PROGRAM_SIZE ((COMMIT_SIZE + WORD - 1u) / WORD * WORD)
#define COMMIT_OFFSET (SECTOR - COMMIT_PROGRAM_SIZE)
#define FLASH_ERRORS (FLASH_SR_OPERR | FLASH_SR_WRPERR | FLASH_SR_PGAERR | FLASH_SR_PGPERR | \
                     FLASH_SR_PGSERR | FLASH_SR_RDERR)
#define APP_SECTORS (SUF2_SLOT_SIZE / SECTOR)

_Static_assert(SUF2_META_OFFSET % SECTOR == 0 && SUF2_APP_OFFSET % SECTOR == 0 &&
               SUF2_SLOT_SIZE >= SECTOR && SUF2_SLOT_SIZE % SECTOR == 0,
               "invalid Black Pill flash alignment");
_Static_assert(SUF2_META_OFFSET >= SUF2_LOADER_SIZE &&
               SECTOR <= SUF2_FLASH_SIZE - SUF2_META_OFFSET &&
               SUF2_APP_OFFSET >= SUF2_META_OFFSET + SECTOR &&
               SUF2_APP_OFFSET <= SUF2_FLASH_SIZE &&
               SUF2_SLOT_SIZE <= SUF2_FLASH_SIZE - SUF2_APP_OFFSET,
               "invalid Black Pill flash layout");
_Static_assert(APP_SECTORS <= 32u, "app-sector erase bitmap is too small");
_Static_assert(JOURNAL_PROGRAM_SIZE <= COMMIT_OFFSET, "journal must not reach the commit word");
_Static_assert(COMMIT_SIZE <= COMMIT_PROGRAM_SIZE, "commit record exceeds its reserved words");
_Static_assert(COMMIT_PROGRAM_SIZE % WORD == 0, "commit record must use whole flash words");

static _Alignas(WORD) uint8_t journal[JOURNAL_PROGRAM_SIZE];
static uint32_t erased_app_sectors;

static const uint8_t *flash(uint32_t offset)
{
    return (const uint8_t *)(SUF2_FLASH_BASE + offset);
}

static bool writable(uint32_t offset, uint32_t length)
{
    return offset >= SUF2_META_OFFSET && length <= SUF2_FLASH_SIZE &&
           offset <= SUF2_FLASH_SIZE - length;
}

static unsigned sector_number(uint32_t offset)
{
    if (offset < 0x10000u) return offset / 0x4000u;
    if (offset < 0x20000u) return 4u;
    return 5u + (offset - 0x20000u) / SECTOR;
}

static void flash_unlock(void)
{
    if (FLASH->CR & FLASH_CR_LOCK) {
        FLASH->KEYR = 0x45670123u;
        FLASH->KEYR = 0xCDEF89ABu;
    }
}

static suf2_status_t flash_result(void)
{
    while (FLASH->SR & FLASH_SR_BSY) {}
    uint32_t errors = FLASH->SR & FLASH_ERRORS;
    FLASH->SR = errors | FLASH_SR_EOP;
    return errors ? SUF2_E_STORAGE : SUF2_OK;
}

static void flash_cache_reset(void)
{
    uint32_t acr = FLASH->ACR;
    FLASH->ACR = acr & ~(FLASH_ACR_ICEN | FLASH_ACR_DCEN);
    FLASH->ACR = (acr & ~(FLASH_ACR_ICEN | FLASH_ACR_DCEN)) | FLASH_ACR_ICRST | FLASH_ACR_DCRST;
    FLASH->ACR = acr & ~(FLASH_ACR_ICEN | FLASH_ACR_DCEN | FLASH_ACR_ICRST | FLASH_ACR_DCRST);
    FLASH->ACR |= acr & (FLASH_ACR_ICEN | FLASH_ACR_DCEN);
}

static suf2_status_t erase_sector(uint32_t offset)
{
    if (!writable(offset, SECTOR) || offset % SECTOR) return SUF2_E_STORAGE;
    flash_unlock();
    FLASH->SR = FLASH_ERRORS | FLASH_SR_EOP;
    FLASH->CR = FLASH_CR_SER | FLASH_CR_PSIZE_1 | (sector_number(offset) << FLASH_CR_SNB_Pos);
    FLASH->CR |= FLASH_CR_STRT;
    suf2_status_t st = flash_result();
    FLASH->CR = FLASH_CR_LOCK;
    if (st == SUF2_OK) flash_cache_reset();
    for (uint32_t i = 0; st == SUF2_OK && i < SECTOR; i += WORD) {
        if (*(const volatile uint32_t *)flash(offset + i) != UINT32_MAX) st = SUF2_E_STORAGE;
    }
    return st;
}

static suf2_status_t program_word(uint32_t offset, const uint8_t bytes[WORD])
{
    if (!writable(offset, WORD) || offset % WORD) return SUF2_E_STORAGE;
    volatile uint32_t *destination = (volatile uint32_t *)(SUF2_FLASH_BASE + offset);
    if (*destination != UINT32_MAX) return SUF2_E_STORAGE;

    uint32_t value;
    memcpy(&value, bytes, sizeof value);
    flash_unlock();
    FLASH->SR = FLASH_ERRORS | FLASH_SR_EOP;
    FLASH->CR = FLASH_CR_PG | FLASH_CR_PSIZE_1;
    *destination = value;
    suf2_status_t st = flash_result();
    FLASH->CR = FLASH_CR_LOCK;
    if (st == SUF2_OK) flash_cache_reset();
    if (st == SUF2_OK && *destination != value) st = SUF2_E_STORAGE;
    return st;
}

static suf2_status_t ensure_app_sector(uint32_t slot_offset)
{
    if (slot_offset >= SUF2_SLOT_SIZE) return SUF2_E_STORAGE;
    uint32_t index = slot_offset / SECTOR;
    uint32_t mask = 1u << index;
    if (erased_app_sectors & mask) return SUF2_OK;
    suf2_status_t st = erase_sector(SUF2_APP_OFFSET + index * SECTOR);
    if (st == SUF2_OK) erased_app_sectors |= mask;
    return st;
}

static suf2_status_t app_read(void *ctx, uint32_t offset, uint8_t *buf, uint32_t length)
{
    (void)ctx;
    if (!buf || length > SUF2_SLOT_SIZE || offset > SUF2_SLOT_SIZE - length) return SUF2_E_STORAGE;
    memcpy(buf, flash(SUF2_APP_OFFSET + offset), length);
    return SUF2_OK;
}

boot_reader_t flash_store_app_reader(void)
{
    return (boot_reader_t){.read = app_read};
}

static suf2_status_t sink_begin(void *ctx)
{
    (void)ctx;
    erased_app_sectors = 0;
    return erase_sector(SUF2_META_OFFSET);
}

static suf2_status_t sink_write(void *ctx, uint32_t offset, const uint8_t *data, uint32_t length)
{
    (void)ctx;
    if (!data || !length || offset % WORD || length > SUF2_SLOT_SIZE ||
        offset > SUF2_SLOT_SIZE - length) return SUF2_E_STORAGE;

    for (uint32_t done = 0; done < length;) {
        uint32_t position = offset + done;
        suf2_status_t st = ensure_app_sector(position);
        if (st != SUF2_OK) return st;

        uint8_t word[WORD] = {0xff, 0xff, 0xff, 0xff};
        uint32_t count = length - done < WORD ? length - done : WORD;
        memcpy(word, data + done, count);
        st = program_word(SUF2_APP_OFFSET + position, word);
        if (st != SUF2_OK) return st;
        done += count;
    }
    return SUF2_OK;
}

const boot_staging_t flash_staging = {.begin = sink_begin, .write = sink_write, .read = app_read};

suf2_status_t flash_store_read_meta(uint8_t manifest[SUF2_MAX_MANIFEST_SIZE], uint32_t *length,
                                    meta_state_t *state)
{
    uint8_t journal_data[JOURNAL_SIZE], commit[COMMIT_SIZE], id[16];
    if (!manifest || !length || !state) return SUF2_E_ARGUMENT;
    *state = META_EMPTY;
    *length = 0;
    memcpy(journal_data, flash(SUF2_META_OFFSET), sizeof journal_data);
    uint32_t manifest_length = boot_internal_rd32(journal_data + 8);
    if (boot_internal_rd32(journal_data) != JOURNAL_MAGIC ||
        boot_internal_rd32(journal_data + 4) != JOURNAL_VERSION ||
        boot_internal_rd32(journal_data + JOURNAL_END) != ~JOURNAL_MAGIC ||
        manifest_length < SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE ||
        manifest_length > SUF2_MAX_MANIFEST_SIZE) return SUF2_OK;
    memcpy(manifest, journal_data + 12, manifest_length);
    *length = manifest_length;
    *state = META_PENDING;
    memcpy(commit, flash(SUF2_META_OFFSET + COMMIT_OFFSET), sizeof commit);
    if (boot_internal_rd32(commit) != COMMIT_MAGIC ||
        boot_internal_rd32(commit + 20) != ~COMMIT_MAGIC) return SUF2_OK;
    suf2_status_t st = boot_package_id(manifest, manifest_length, id);
    if (st != SUF2_OK) return st;
    if (memcmp(id, commit + 4, sizeof id) == 0) *state = META_COMMITTED;
    return SUF2_OK;
}

static suf2_status_t write_journal(const uint8_t *manifest, uint32_t length)
{
    uint8_t id[16];
    suf2_status_t st = boot_package_id(manifest, length, id);
    if (st != SUF2_OK) return st;

    memset(journal, 0xff, sizeof journal);
    boot_internal_wr32(journal, JOURNAL_MAGIC);
    boot_internal_wr32(journal + 4, JOURNAL_VERSION);
    boot_internal_wr32(journal + 8, length);
    memcpy(journal + 12, manifest, length);
    boot_internal_wr32(journal + JOURNAL_END, ~JOURNAL_MAGIC);
    if ((st = erase_sector(SUF2_META_OFFSET)) != SUF2_OK) return st;
    for (uint32_t offset = 0; offset < JOURNAL_PROGRAM_SIZE; offset += WORD) {
        st = program_word(SUF2_META_OFFSET + offset, journal + offset);
        if (st != SUF2_OK) return st;
    }

    memset(journal, 0xff, COMMIT_PROGRAM_SIZE);
    boot_internal_wr32(journal, COMMIT_MAGIC);
    memcpy(journal + 4, id, sizeof id);
    boot_internal_wr32(journal + 20, ~COMMIT_MAGIC);
    for (uint32_t offset = 0; offset < COMMIT_PROGRAM_SIZE; offset += WORD) {
        st = program_word(SUF2_META_OFFSET + COMMIT_OFFSET + offset, journal + offset);
        if (st != SUF2_OK) return st;
    }
    return SUF2_OK;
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

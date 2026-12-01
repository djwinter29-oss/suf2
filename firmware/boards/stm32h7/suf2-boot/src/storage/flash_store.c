// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/*
 * STM32H7 internal flash: 128 KiB erase sectors, programmed in 32-byte flash
 * words that carry ECC. A word can be programmed only once after an erase, so
 * the slot sector being received is assembled in RAM and written when the
 * session moves to another sector or finishes.
 */
#include "flash_store.h"

#include <string.h>

#include "stm32h7xx.h"
#include "suf2_board_config.h"
#include "update/image_verify.h"
#include "update/internal.h"

#define SECTOR 0x20000u
#define WORD 32u
#define BANK_SIZE 0x100000u
#define JOURNAL_MAGIC 0x4C4A3253u
#define COMMIT_MAGIC 0x4B4F3253u
#define JOURNAL_VERSION 2u
#define JOURNAL_END (12u + SUF2_MAX_MANIFEST_SIZE)
#define JOURNAL_SIZE (JOURNAL_END + 4u)
#define JOURNAL_PROGRAM_SIZE ((JOURNAL_SIZE + WORD - 1u) / WORD * WORD)
#define COMMIT_OFFSET (SECTOR - WORD)
#define COMMIT_SIZE (4u + 16u + 4u)
#define NO_SECTOR UINT32_MAX
#define SR_ERRORS (FLASH_SR_WRPERR | FLASH_SR_PGSERR | FLASH_SR_STRBERR | FLASH_SR_INCERR | FLASH_SR_OPERR | \
                   FLASH_SR_RDPERR | FLASH_SR_RDSERR | FLASH_SR_SNECCERR | FLASH_SR_DBECCERR)
#define CCR_CLEAR (FLASH_CCR_CLR_EOP | FLASH_CCR_CLR_WRPERR | FLASH_CCR_CLR_PGSERR | FLASH_CCR_CLR_STRBERR | \
                   FLASH_CCR_CLR_INCERR | FLASH_CCR_CLR_OPERR | FLASH_CCR_CLR_RDPERR | FLASH_CCR_CLR_RDSERR | \
                   FLASH_CCR_CLR_SNECCERR | FLASH_CCR_CLR_DBECCERR)

_Static_assert(JOURNAL_PROGRAM_SIZE <= COMMIT_OFFSET, "journal must not reach the commit word");
_Static_assert(COMMIT_SIZE <= WORD, "commit record must fit one flash word");
_Static_assert(SUF2_META_OFFSET % SECTOR == 0 && SUF2_APP_OFFSET % SECTOR == 0 &&
               SUF2_SLOT_SIZE >= SECTOR && SUF2_SLOT_SIZE % SECTOR == 0, "invalid flash alignment");
_Static_assert(SUF2_META_OFFSET >= SUF2_LOADER_SIZE && SECTOR <= SUF2_FLASH_SIZE - SUF2_META_OFFSET &&
               SUF2_APP_OFFSET >= SUF2_META_OFFSET + SECTOR && SUF2_APP_OFFSET <= SUF2_FLASH_SIZE &&
               SUF2_SLOT_SIZE <= SUF2_FLASH_SIZE - SUF2_APP_OFFSET, "invalid flash layout");

typedef struct {
    volatile uint32_t *keyr, *cr, *sr, *ccr;
} bank_t;

static _Alignas(WORD) uint8_t cache[SECTOR];
static uint32_t cache_sector = NO_SECTOR; /* slot offset of the cached sector */
static _Alignas(WORD) uint8_t journal[JOURNAL_PROGRAM_SIZE];

static const uint8_t *flash(uint32_t offset)
{
    return (const uint8_t *)(SUF2_FLASH_BASE + offset);
}

static bool writable(uint32_t offset, uint32_t len)
{
    return offset >= SUF2_META_OFFSET && len <= SUF2_FLASH_SIZE && offset <= SUF2_FLASH_SIZE - len;
}

static bank_t bank_of(uint32_t offset)
{
    if (offset < BANK_SIZE) return (bank_t){&FLASH->KEYR1, &FLASH->CR1, &FLASH->SR1, &FLASH->CCR1};
    return (bank_t){&FLASH->KEYR2, &FLASH->CR2, &FLASH->SR2, &FLASH->CCR2};
}

static void bank_unlock(bank_t b)
{
    if (*b.cr & FLASH_CR_LOCK) {
        *b.keyr = 0x45670123u;
        *b.keyr = 0xCDEF89ABu;
    }
}

static suf2_status_t bank_wait(bank_t b)
{
    while (*b.sr & (FLASH_SR_QW | FLASH_SR_BSY)) {}
    uint32_t errors = *b.sr & SR_ERRORS;
    *b.ccr = CCR_CLEAR;
    return errors ? SUF2_E_STORAGE : SUF2_OK;
}

static suf2_status_t erase_sector(uint32_t offset)
{
    if (!writable(offset, SECTOR) || offset % SECTOR) return SUF2_E_STORAGE;
    bank_t b = bank_of(offset);
    bank_unlock(b);
    *b.ccr = CCR_CLEAR;
    *b.cr = FLASH_CR_SER | FLASH_CR_PSIZE_1 | (((offset % BANK_SIZE) / SECTOR) << FLASH_CR_SNB_Pos);
    *b.cr |= FLASH_CR_START;
    suf2_status_t st = bank_wait(b);
    *b.cr = FLASH_CR_LOCK;
    for (uint32_t i = 0; st == SUF2_OK && i < SECTOR; i += 4) {
        if (*(const volatile uint32_t *)flash(offset + i) != UINT32_MAX) st = SUF2_E_STORAGE;
    }
    return st;
}

/* Programs whole flash words; each must still be erased. */
static suf2_status_t program_words(uint32_t offset, const uint8_t *data, uint32_t len)
{
    if (!writable(offset, len) || offset % WORD || len % WORD) return SUF2_E_STORAGE;
    bank_t b = bank_of(offset);
    bank_unlock(b);
    *b.ccr = CCR_CLEAR;
    suf2_status_t st = SUF2_OK;
    for (uint32_t done = 0; st == SUF2_OK && done < len; done += WORD) {
        volatile uint32_t *dst = (volatile uint32_t *)(SUF2_FLASH_BASE + offset + done);
        uint32_t words[WORD / 4];
        memcpy(words, data + done, WORD);
        *b.cr = FLASH_CR_PG | FLASH_CR_PSIZE_1;
        __ISB();
        __DSB();
        for (unsigned i = 0; i < WORD / 4; i++) dst[i] = words[i];
        __ISB();
        __DSB();
        st = bank_wait(b);
        *b.cr &= ~FLASH_CR_PG;
    }
    *b.cr = FLASH_CR_LOCK;
    if (st == SUF2_OK && memcmp(flash(offset), data, len) != 0) st = SUF2_E_STORAGE;
    return st;
}

static bool erased(const uint8_t *word)
{
    for (unsigned i = 0; i < WORD; i++) {
        if (word[i] != 0xffu) return false;
    }
    return true;
}

/* Writes the cached sector to the slot, erasing first only if a programmed word must change. */
static suf2_status_t cache_flush(void)
{
    if (cache_sector == NO_SECTOR) return SUF2_OK;
    uint32_t physical = SUF2_APP_OFFSET + cache_sector;
    const uint8_t *current = flash(physical);
    bool erase_required = false;
    for (uint32_t i = 0; i < SECTOR && !erase_required; i += WORD) {
        if (memcmp(current + i, cache + i, WORD) != 0 && !erased(current + i)) erase_required = true;
    }
    if (erase_required) {
        suf2_status_t st = erase_sector(physical);
        if (st != SUF2_OK) return st;
    }
    for (uint32_t i = 0; i < SECTOR; i += WORD) {
        if (erased(cache + i) || memcmp(current + i, cache + i, WORD) == 0) continue;
        suf2_status_t st = program_words(physical + i, cache + i, WORD);
        if (st != SUF2_OK) return st;
    }
    return memcmp(current, cache, SECTOR) == 0 ? SUF2_OK : SUF2_E_STORAGE;
}

static suf2_status_t cache_select(uint32_t slot_sector)
{
    if (cache_sector == slot_sector) return SUF2_OK;
    suf2_status_t st = cache_flush();
    if (st != SUF2_OK) return st;
    cache_sector = NO_SECTOR;
    memcpy(cache, flash(SUF2_APP_OFFSET + slot_sector), SECTOR);
    cache_sector = slot_sector;
    return SUF2_OK;
}

static suf2_status_t app_read(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len)
{
    (void)ctx;
    if (len > SUF2_SLOT_SIZE || offset > SUF2_SLOT_SIZE - len) return SUF2_E_STORAGE;
    memcpy(buf, flash(SUF2_APP_OFFSET + offset), len);
    return SUF2_OK;
}

boot_reader_t flash_store_app_reader(void)
{
    return (boot_reader_t){.read = app_read};
}

/* Session reads see blocks that are still in the RAM sector. */
static suf2_status_t staged_read(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len)
{
    (void)ctx;
    if (len > SUF2_SLOT_SIZE || offset > SUF2_SLOT_SIZE - len) return SUF2_E_STORAGE;
    for (uint32_t done = 0; done < len;) {
        uint32_t pos = offset + done;
        uint32_t sector = pos / SECTOR * SECTOR;
        uint32_t n = SECTOR - (pos - sector) < len - done ? SECTOR - (pos - sector) : len - done;
        const uint8_t *src = sector == cache_sector ? cache + (pos - sector) : flash(SUF2_APP_OFFSET + pos);
        memcpy(buf + done, src, n);
        done += n;
    }
    return SUF2_OK;
}

static suf2_status_t sink_begin(void *ctx)
{
    (void)ctx;
    cache_sector = NO_SECTOR;
    return erase_sector(SUF2_META_OFFSET);
}

static suf2_status_t sink_write(void *ctx, uint32_t offset, const uint8_t *data, uint32_t len)
{
    (void)ctx;
    if (!data || !len || len > SUF2_SLOT_SIZE || offset > SUF2_SLOT_SIZE - len) return SUF2_E_STORAGE;
    for (uint32_t done = 0; done < len;) {
        uint32_t pos = offset + done;
        uint32_t sector = pos / SECTOR * SECTOR;
        uint32_t in_sector = pos - sector;
        uint32_t n = SECTOR - in_sector < len - done ? SECTOR - in_sector : len - done;
        suf2_status_t st = cache_select(sector);
        if (st != SUF2_OK) return st;
        memcpy(cache + in_sector, data + done, n);
        done += n;
    }
    return SUF2_OK;
}

const boot_staging_t flash_staging = {.begin = sink_begin, .write = sink_write, .read = staged_read};

suf2_status_t flash_store_read_meta(uint8_t manifest[SUF2_MAX_MANIFEST_SIZE], uint32_t *length,
                                    meta_state_t *state)
{
    uint8_t j[JOURNAL_SIZE], c[COMMIT_SIZE], id[16];
    if (!manifest || !length || !state) return SUF2_E_ARGUMENT;
    *state = META_EMPTY;
    *length = 0;
    memcpy(j, flash(SUF2_META_OFFSET), sizeof j);
    uint32_t m = boot_internal_rd32(j + 8);
    if (boot_internal_rd32(j) != JOURNAL_MAGIC || boot_internal_rd32(j + 4) != JOURNAL_VERSION ||
        boot_internal_rd32(j + JOURNAL_END) != ~JOURNAL_MAGIC ||
        m < SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE || m > SUF2_MAX_MANIFEST_SIZE)
        return SUF2_OK;
    memcpy(manifest, j + 12, m);
    *length = m;
    *state = META_PENDING;
    memcpy(c, flash(SUF2_META_OFFSET + COMMIT_OFFSET), sizeof c);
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

    memset(journal, 0xff, sizeof journal);
    boot_internal_wr32(journal, JOURNAL_MAGIC);
    boot_internal_wr32(journal + 4, JOURNAL_VERSION);
    boot_internal_wr32(journal + 8, length);
    memcpy(journal + 12, manifest, length);
    boot_internal_wr32(journal + JOURNAL_END, ~JOURNAL_MAGIC);
    if ((st = erase_sector(SUF2_META_OFFSET)) != SUF2_OK) return st;
    if ((st = program_words(SUF2_META_OFFSET, journal, JOURNAL_PROGRAM_SIZE)) != SUF2_OK) return st;

    memset(journal, 0xff, WORD);
    boot_internal_wr32(journal, COMMIT_MAGIC);
    memcpy(journal + 4, id, 16);
    boot_internal_wr32(journal + 20, ~COMMIT_MAGIC);
    return program_words(SUF2_META_OFFSET + COMMIT_OFFSET, journal, WORD);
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
    suf2_status_t st = cache_flush();
    if (st != SUF2_OK) return st;
    boot_manifest_t info;
    st = boot_verify_candidate(session, &info);
    if (st != SUF2_OK) return st;
    boot_reader_t installed = flash_store_app_reader();
    st = boot_internal_verify_regions(&info, session->cfg.target, &installed);
    return st == SUF2_OK ? write_journal(session->manifest, session->manifest_length) : st;
}

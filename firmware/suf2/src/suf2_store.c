// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_store.c
 * @brief Transactional NOR-flash application-slot store implementation.
 */
#include "suf2/suf2_store.h"

#include <string.h>

#include "suf2_format.h"

/** @brief Erase-sector size required by the store layout. */
#define SECTOR SUF2_STORE_SECTOR_SIZE
/** @brief Program-page size required by the store layout. */
#define PAGE SUF2_STORE_PAGE_SIZE
/** @brief Journal record marker. */
#define JOURNAL_MAGIC 0x4C4A3253u
/** @brief Commit record marker. */
#define COMMIT_MAGIC 0x4B4F3253u
/** @brief Current on-flash journal encoding version. */
#define JOURNAL_VERSION 2u
/** @brief Byte offset of the journal's trailing integrity marker. */
#define JOURNAL_END (12u + SUF2_MAX_MANIFEST_SIZE)
/** @brief Number of bytes read to inspect the complete journal. */
#define JOURNAL_SIZE (JOURNAL_END + 4u)
/** @brief Byte offset of the dedicated commit page within the metadata sector. */
#define COMMIT_OFFSET (SECTOR - PAGE)
/** @brief Number of bytes read to inspect the commit record. */
#define COMMIT_SIZE (4u + 16u + 4u)

_Static_assert(JOURNAL_SIZE <= COMMIT_OFFSET, "journal must not reach the commit page");

/**
 * @brief Decode a little-endian 32-bit store-record field.
 * @param p Pointer to at least four bytes.
 * @return Decoded unsigned value.
 */
static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/**
 * @brief Encode a little-endian 32-bit store-record field.
 * @param p Destination with room for four bytes.
 * @param v Unsigned value to encode.
 */
static void put32(uint8_t *p, uint32_t v)
{
    for (unsigned i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}

/**
 * @brief Validate a flash layout and bind its callbacks and erase bitmap.
 * @param s Caller-owned store state.
 * @param c Flash geometry, callbacks, and caller-owned erase tracking.
 * @return SUF2_OK on success or SUF2_E_ARGUMENT for missing callbacks,
 *         invalid geometry, out-of-range storage, or a short bitmap.
 */
suf2_status_t suf2_store_init(suf2_store_t *s, const suf2_store_config_t *c)
{
    if (!s || !c || !c->read || !c->erase || !c->program || !c->slot_size ||
        c->meta_offset % SECTOR || c->app_offset % SECTOR || c->slot_size % SECTOR ||
        c->meta_offset > c->flash_size || SECTOR > c->flash_size - c->meta_offset ||
        c->app_offset < c->meta_offset + SECTOR || c->app_offset > c->flash_size ||
        c->slot_size > c->flash_size - c->app_offset)
        return SUF2_E_ARGUMENT;
    s->cfg = *c;
    return SUF2_OK;
}

/**
 * @brief Check whether a flash range is within the store-owned flash region.
 * @param s Initialized store.
 * @param offset Physical flash offset.
 * @param len Range length in bytes.
 * @return `true` when the entire range begins at or after metadata and ends
 *         within flash.
 */
static bool writable(const suf2_store_t *s, uint32_t offset, uint32_t len)
{
    return offset >= s->cfg.meta_offset && len <= s->cfg.flash_size && offset <= s->cfg.flash_size - len;
}

/**
 * @brief Erase an aligned range after checking store ownership and bounds.
 * @param s Initialized store.
 * @param offset Physical flash offset; must be sector-aligned.
 * @param len Number of bytes; must be a sector multiple.
 * @return SUF2_OK on callback success, otherwise a storage error.
 */
static suf2_status_t erase(suf2_store_t *s, uint32_t offset, uint32_t len)
{
    if (!writable(s, offset, len) || offset % SECTOR || len % SECTOR) return SUF2_E_STORAGE;
    return s->cfg.erase(s->cfg.ctx, offset, len);
}

/**
 * @brief Program an aligned range after checking store ownership and bounds.
 * @param s Initialized store.
 * @param offset Physical flash offset; must be page-aligned.
 * @param data Source bytes to program.
 * @param len Number of bytes; must be a page multiple.
 * @return SUF2_OK on callback success, otherwise a storage error.
 */
static suf2_status_t program(suf2_store_t *s, uint32_t offset, const uint8_t *data, uint32_t len)
{
    if (!writable(s, offset, len) || offset % PAGE || len % PAGE) return SUF2_E_STORAGE;
    return s->cfg.program(s->cfg.ctx, offset, data, len);
}

/**
 * @brief Program modified pages from a sector buffer, erasing when required.
 * @param s Initialized store.
 * @param physical Physical flash address of the sector.
 * @param buf Full sector image containing the desired bytes.
 * @param first_page First page to program when erase is unnecessary.
 * @param end_page Exclusive page boundary when erase is unnecessary.
 * @param erase_required Whether the old contents require a sector erase.
 * @return SUF2_OK after programming, or the erase/program error.
 */
static suf2_status_t program_sector(suf2_store_t *s, uint32_t physical, const uint8_t *buf,
                                    uint32_t first_page, uint32_t end_page, bool erase_required)
{
    if (physical % SECTOR || first_page % PAGE || end_page % PAGE || first_page > end_page ||
        end_page > SECTOR)
        return SUF2_E_STORAGE;
    if (erase_required) {
        suf2_status_t st = erase(s, physical, SECTOR);
        if (st != SUF2_OK) return st;
        first_page = 0;
        end_page = SECTOR;
    }
    for (uint32_t page = first_page; page < end_page; page += PAGE) {
        suf2_status_t st = program(s, physical + page, buf + page, PAGE);
        if (st != SUF2_OK) return st;
    }
    return SUF2_OK;
}

/**
 * @brief Update part of an application erase sector without losing its other bytes.
 * @param s Initialized store.
 * @param slot_sector Slot-relative, sector-aligned offset.
 * @param in_sector Byte offset of the update within the sector.
 * @param data Replacement bytes.
 * @param len Number of replacement bytes.
 * @return SUF2_OK after programming, or a read, erase, or program error.
 */
static suf2_status_t update_sector(suf2_store_t *s, uint32_t slot_sector, uint32_t in_sector,
                                   const uint8_t *data, uint32_t len)
{
    uint8_t *buf = s->scratch.bytes;
    if (slot_sector % SECTOR || slot_sector > s->cfg.slot_size - SECTOR ||
        in_sector >= SECTOR || !len || len > SECTOR - in_sector || !data)
        return SUF2_E_STORAGE;

    uint32_t physical = s->cfg.app_offset + slot_sector;
    suf2_status_t st = s->cfg.read(s->cfg.ctx, physical, buf, SECTOR);
    if (st != SUF2_OK) return st;

    bool erase_required = false;
    for (uint32_t i = 0; i < len; i++) {
        if ((buf[in_sector + i] & data[i]) != data[i]) erase_required = true;
    }
    memcpy(buf + in_sector, data, len);

    uint32_t first_page = (in_sector / PAGE) * PAGE;
    uint32_t end_page = ((in_sector + len + PAGE - 1u) / PAGE) * PAGE;
    return program_sector(s, physical, buf, first_page, end_page, erase_required);
}

/**
 * @brief Read bytes from the application slot using slot-relative offsets.
 * @param ctx Initialized store passed through the reader or staging callback.
 * @param offset Byte offset from the beginning of the application slot.
 * @param buf Destination for @p len bytes.
 * @param len Number of bytes to read.
 * @return SUF2_OK on callback success or SUF2_E_STORAGE if the range exceeds
 *         the slot.
 */
static suf2_status_t app_read(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len)
{
    suf2_store_t *s = ctx;
    if (len > s->cfg.slot_size || offset > s->cfg.slot_size - len) return SUF2_E_STORAGE;
    return s->cfg.read(s->cfg.ctx, s->cfg.app_offset + offset, buf, len);
}

/**
 * @brief Create a reader mapping target-relative offsets to the application slot.
 * @param s Initialized store that remains alive while the reader is used.
 * @return Reader whose callback reads from the configured application slot.
 */
suf2_reader_t suf2_store_app_reader(suf2_store_t *s)
{
    return (suf2_reader_t){.ctx = s, .read = app_read};
}

/**
 * @brief Invalidate the previous journal and commit before a new reception.
 * @param ctx Initialized store passed through the staging callback.
 * @return SUF2_OK when the metadata sector is erased; otherwise the erase
 *         callback's error.
 */
static suf2_status_t sink_begin(void *ctx)
{
    suf2_store_t *s = ctx;
    return erase(s, s->cfg.meta_offset, SECTOR);
}

/**
 * @brief Stage plaintext while preserving other bytes in touched sectors.
 * @param ctx Initialized store passed through the staging callback.
 * @param offset Slot-relative destination offset.
 * @param data Source plaintext bytes.
 * @param len Number of bytes; must be nonzero and fit within the slot.
 * @return SUF2_OK after affected pages are merged and programmed;
 *         otherwise a storage error.
 */
static suf2_status_t sink_write(void *ctx, uint32_t offset, const uint8_t *data, uint32_t len)
{
    suf2_store_t *s = ctx;
    if (!data || !len || len > s->cfg.slot_size || offset > s->cfg.slot_size - len)
        return SUF2_E_STORAGE;
    for (uint32_t done = 0; done < len;) {
        uint32_t pos = offset + done;
        uint32_t sector = pos / SECTOR * SECTOR;
        uint32_t in_sector = pos - sector;
        uint32_t n = SECTOR - in_sector < len - done ? SECTOR - in_sector : len - done;
        suf2_status_t st = update_sector(s, sector, in_sector, data + done, n);
        if (st != SUF2_OK) return st;
        done += n;
    }
    return SUF2_OK;
}

/**
 * @brief Create staging callbacks backed by the configured application slot.
 * @param s Initialized store that remains alive while callbacks are used.
 * @return Staging interface that invalidates metadata on begin, preserves
 *         non-updated sector bytes while writing plaintext, and reads it back.
 */
suf2_staging_t suf2_store_sink(suf2_store_t *s)
{
    return (suf2_staging_t){.ctx = s, .begin = sink_begin, .write = sink_write, .read = app_read};
}

/**
 * @brief Read the journal and report whether it is empty, pending, or committed.
 * @param s Initialized store.
 * @param manifest Destination with capacity for @ref SUF2_MAX_MANIFEST_SIZE.
 * @param length Receives the retained manifest length, or zero when empty.
 * @param state Receives the decoded metadata state.
 * @return SUF2_OK when metadata is readable, even if invalid or empty;
 *         otherwise a flash-read or package-ID error.
 */
suf2_status_t suf2_store_read_meta(suf2_store_t *s, uint8_t manifest[SUF2_MAX_MANIFEST_SIZE], uint32_t *length,
                                  suf2_meta_state_t *state)
{
    uint8_t j[JOURNAL_SIZE], c[COMMIT_SIZE], id[16];
    if (!s || !manifest || !length || !state) return SUF2_E_ARGUMENT;
    *state = SUF2_META_EMPTY;
    *length = 0;
    suf2_status_t st = s->cfg.read(s->cfg.ctx, s->cfg.meta_offset, j, sizeof j);
    if (st != SUF2_OK) return st;
    uint32_t m = get32(j + 8);
    if (get32(j) != JOURNAL_MAGIC || get32(j + 4) != JOURNAL_VERSION || get32(j + JOURNAL_END) != ~JOURNAL_MAGIC ||
        m < SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE || m > SUF2_MAX_MANIFEST_SIZE)
        return SUF2_OK;
    memcpy(manifest, j + 12, m);
    *length = m;
    *state = SUF2_META_PENDING;
    st = s->cfg.read(s->cfg.ctx, s->cfg.meta_offset + COMMIT_OFFSET, c, sizeof c);
    if (st != SUF2_OK) return st;
    if (get32(c) != COMMIT_MAGIC || get32(c + 20) != ~COMMIT_MAGIC) return SUF2_OK;
    if ((st = suf2_package_id(manifest, m, id)) != SUF2_OK) return st;
    if (memcmp(id, c + 4, 16) == 0) *state = SUF2_META_COMMITTED;
    return SUF2_OK;
}

/**
 * @brief Verify installed regions, journal the manifest, and write its commit.
 * @param s Initialized store.
 * @param manifest Serialized manifest to retain.
 * @param length Number of bytes in @p manifest.
 * @param policy Protected local verification policy and keys.
 * @param target Protected target window used to map addresses into the slot.
 * @return SUF2_OK after the commit record is programmed; otherwise a
 *         verification, storage, or argument status.
 *
 * The installed image is verified before any metadata is committed. A pending
 * journal can be safely passed to this function again after interruption.
 */
suf2_status_t suf2_store_commit(suf2_store_t *s, const uint8_t *manifest, uint32_t length,
                                const suf2_policy_t *policy, const suf2_target_t *target)
{
    if (!s || !manifest || !policy || !target || length > SUF2_MAX_MANIFEST_SIZE) return SUF2_E_ARGUMENT;
    uint8_t id[16];
    uint8_t *buf = s->scratch.bytes;
    suf2_reader_t installed = suf2_store_app_reader(s);

    /* Nothing is journaled unless the installed bytes already match the signed regions. */
    suf2_status_t st = suf2_verify_boot(manifest, length, policy, target, &installed, NULL);
    if (st != SUF2_OK) return st;
    if ((st = suf2_package_id(manifest, length, id)) != SUF2_OK) return st;

    memset(buf, 0xff, 2 * PAGE);
    put32(buf, JOURNAL_MAGIC);
    put32(buf + 4, JOURNAL_VERSION);
    put32(buf + 8, length);
    memcpy(buf + 12, manifest, length);
    put32(buf + JOURNAL_END, ~JOURNAL_MAGIC);
    if ((st = erase(s, s->cfg.meta_offset, SECTOR)) != SUF2_OK) return st;
    if ((st = program(s, s->cfg.meta_offset, buf, 2 * PAGE)) != SUF2_OK) return st;

    memset(buf, 0xff, PAGE);
    put32(buf, COMMIT_MAGIC);
    memcpy(buf + 4, id, 16);
    put32(buf + 20, ~COMMIT_MAGIC);
    st = program(s, s->cfg.meta_offset + COMMIT_OFFSET, buf, PAGE);
    memset(buf, 0, SECTOR);
    return st;
}

/**
 * @brief Copy each signed region from the candidate into its slot-relative range.
 * @param s Initialized store.
 * @param info Parsed and authorized manifest fields.
 * @param target Target base used to translate signed addresses to slot offsets.
 * @param candidate Reader for candidate plaintext.
 * @return SUF2_OK after all regions are copied, or a bounds, alignment, reader,
 *         erase, or program error.
 */
static suf2_status_t copy_regions(suf2_store_t *s, const suf2_manifest_t *info, const suf2_target_t *target,
                                  const suf2_reader_t *candidate)
{
    uint8_t *buf = s->scratch.bytes;
    for (uint32_t j = 0; j < info->region_count; j++) {
        uint32_t base = info->regions[j].start - target->execution_base;
        uint32_t len = info->regions[j].length;
        for (uint32_t off = 0; off < len; off += SECTOR) {
            uint32_t n = len - off < SECTOR ? len - off : SECTOR;
            uint32_t physical = s->cfg.app_offset + base + off;
            suf2_status_t st = s->cfg.read(s->cfg.ctx, physical, buf, SECTOR);
            if (st != SUF2_OK) return st;
            bool erase_required = false;
            for (uint32_t copied = 0; copied < n;) {
                uint8_t page_data[PAGE];
                uint32_t chunk = n - copied < PAGE ? n - copied : PAGE;
                st = candidate->read(candidate->ctx, base + off + copied, page_data, chunk);
                if (st != SUF2_OK) return SUF2_E_STORAGE;
                for (uint32_t i = 0; i < chunk; i++) {
                    if ((buf[copied + i] & page_data[i]) != page_data[i]) erase_required = true;
                }
                memcpy(buf + copied, page_data, chunk);
                copied += chunk;
            }
            uint32_t end_page = ((n + PAGE - 1u) / PAGE) * PAGE;
            st = program_sector(s, physical, buf, 0, end_page, erase_required);
            if (st != SUF2_OK) return st;
        }
    }
    return SUF2_OK;
}

/**
 * @brief Check all candidate regions against application-slot erase geometry.
 * @param s Initialized store.
 * @param info Authenticated manifest fields.
 * @param target Protected target address window.
 * @return SUF2_OK when every region fits without an out-of-slot sector access.
 */
static suf2_status_t preflight_regions(const suf2_store_t *s, const suf2_manifest_t *info,
                                       const suf2_target_t *target)
{
    for (uint32_t j = 0; j < info->region_count; j++) {
        const suf2_region_t *region = &info->regions[j];
        if (region->start < target->execution_base) return SUF2_E_POLICY_ADDRESS;
        uint32_t base = region->start - target->execution_base;
        if (base % SECTOR) return SUF2_E_POLICY_ADDRESS;
        if (base > s->cfg.slot_size || region->length > s->cfg.slot_size - base)
            return SUF2_E_POLICY_SIZE;
        uint64_t sector_end =
            (uint64_t)base + ((uint64_t)region->length + SECTOR - 1u) / SECTOR * SECTOR;
        if (sector_end > s->cfg.slot_size) return SUF2_E_POLICY_SIZE;
    }
    return SUF2_OK;
}

/**
 * @brief Verify a candidate, copy its regions, and commit the installed image.
 * @param s Initialized store.
 * @param manifest Serialized manifest describing the candidate.
 * @param length Number of bytes in @p manifest.
 * @param policy Protected local verification policy and keys.
 * @param target Protected target address window and region alignment.
 * @param candidate Reader for candidate plaintext at target-relative offsets.
 * @return SUF2_OK after verification, copy, installed-image verification, and
 *         commit; otherwise the error that stopped installation.
 *
 * The candidate and every region-to-slot mapping are verified before the first
 * destructive flash operation. Failure after copying starts can leave a
 * partially updated slot.
 */
suf2_status_t suf2_store_install(suf2_store_t *s, const uint8_t *manifest, uint32_t length,
                                const suf2_policy_t *policy, const suf2_target_t *target,
                                const suf2_reader_t *candidate)
{
    suf2_manifest_t info;
    if (!s || !manifest || !policy || !target || !candidate || !candidate->read) return SUF2_E_ARGUMENT;
    suf2_status_t st = suf2_verify_stored(manifest, length, policy, target, candidate, &info);
    if (st != SUF2_OK) return st;
    st = preflight_regions(s, &info, target);
    if (st != SUF2_OK) return st;
    if ((st = erase(s, s->cfg.meta_offset, SECTOR)) != SUF2_OK) return st;
    st = copy_regions(s, &info, target, candidate);
    if (st != SUF2_OK) {
        memset(s->scratch.bytes, 0, SECTOR);
        return st;
    }
    return suf2_store_commit(s, manifest, length, policy, target);
}

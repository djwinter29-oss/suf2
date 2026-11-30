// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

#include "slot_store.h"

#include <string.h>

#include "update_helpers.h"

#define SECTOR BOOT_STORE_SECTOR_SIZE
#define PAGE BOOT_STORE_PAGE_SIZE
#define JOURNAL_MAGIC 0x4C4A3253u
#define COMMIT_MAGIC 0x4B4F3253u
#define JOURNAL_VERSION 2u
#define JOURNAL_END (12u + SUF2_MAX_MANIFEST_SIZE)
#define JOURNAL_SIZE (JOURNAL_END + 4u)
#define COMMIT_OFFSET (SECTOR - PAGE)
#define COMMIT_SIZE (4u + 16u + 4u)

_Static_assert(JOURNAL_SIZE <= COMMIT_OFFSET, "journal must not reach the commit page");

suf2_status_t boot_store_init(boot_store_t *s, const boot_store_config_t *c)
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

static bool writable(const boot_store_t *s, uint32_t offset, uint32_t len)
{
    return offset >= s->cfg.meta_offset && len <= s->cfg.flash_size && offset <= s->cfg.flash_size - len;
}

static suf2_status_t erase(boot_store_t *s, uint32_t offset, uint32_t len)
{
    if (!writable(s, offset, len) || offset % SECTOR || len % SECTOR) return SUF2_E_STORAGE;
    return s->cfg.erase(s->cfg.ctx, offset, len);
}

static suf2_status_t program(boot_store_t *s, uint32_t offset, const uint8_t *data, uint32_t len)
{
    if (!writable(s, offset, len) || offset % PAGE || len % PAGE) return SUF2_E_STORAGE;
    return s->cfg.program(s->cfg.ctx, offset, data, len);
}

static suf2_status_t program_sector(boot_store_t *s, uint32_t physical, const uint8_t *buf,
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

static suf2_status_t update_sector(boot_store_t *s, uint32_t slot_sector, uint32_t in_sector,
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

static suf2_status_t app_read(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len)
{
    boot_store_t *s = ctx;
    if (len > s->cfg.slot_size || offset > s->cfg.slot_size - len) return SUF2_E_STORAGE;
    return s->cfg.read(s->cfg.ctx, s->cfg.app_offset + offset, buf, len);
}

boot_reader_t boot_store_app_reader(boot_store_t *s)
{
    return (boot_reader_t){.ctx = s, .read = app_read};
}

static suf2_status_t sink_begin(void *ctx)
{
    boot_store_t *s = ctx;
    return erase(s, s->cfg.meta_offset, SECTOR);
}

static suf2_status_t sink_write(void *ctx, uint32_t offset, const uint8_t *data, uint32_t len)
{
    boot_store_t *s = ctx;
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

boot_staging_t boot_store_sink(boot_store_t *s)
{
    return (boot_staging_t){.ctx = s, .begin = sink_begin, .write = sink_write, .read = app_read};
}

suf2_status_t boot_store_read_meta(boot_store_t *s, uint8_t manifest[SUF2_MAX_MANIFEST_SIZE], uint32_t *length,
                                  boot_meta_state_t *state)
{
    uint8_t j[JOURNAL_SIZE], c[COMMIT_SIZE], id[16];
    if (!s || !manifest || !length || !state) return SUF2_E_ARGUMENT;
    *state = BOOT_META_EMPTY;
    *length = 0;
    suf2_status_t st = s->cfg.read(s->cfg.ctx, s->cfg.meta_offset, j, sizeof j);
    if (st != SUF2_OK) return st;
    uint32_t m = boot_internal_rd32(j + 8);
    if (boot_internal_rd32(j) != JOURNAL_MAGIC || boot_internal_rd32(j + 4) != JOURNAL_VERSION || boot_internal_rd32(j + JOURNAL_END) != ~JOURNAL_MAGIC ||
        m < SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE || m > SUF2_MAX_MANIFEST_SIZE)
        return SUF2_OK;
    memcpy(manifest, j + 12, m);
    *length = m;
    *state = BOOT_META_PENDING;
    st = s->cfg.read(s->cfg.ctx, s->cfg.meta_offset + COMMIT_OFFSET, c, sizeof c);
    if (st != SUF2_OK) return st;
    if (boot_internal_rd32(c) != COMMIT_MAGIC || boot_internal_rd32(c + 20) != ~COMMIT_MAGIC) return SUF2_OK;
    if ((st = boot_package_id(manifest, m, id)) != SUF2_OK) return st;
    if (memcmp(id, c + 4, 16) == 0) *state = BOOT_META_COMMITTED;
    return SUF2_OK;
}

static suf2_status_t write_journal(boot_store_t *s, const uint8_t *manifest, uint32_t length)
{
    uint8_t id[16];
    uint8_t *buf = s->scratch.bytes;
    suf2_status_t st = boot_package_id(manifest, length, id);
    if (st != SUF2_OK) return st;

    memset(buf, 0xff, 2 * PAGE);
    boot_internal_wr32(buf, JOURNAL_MAGIC);
    boot_internal_wr32(buf + 4, JOURNAL_VERSION);
    boot_internal_wr32(buf + 8, length);
    memcpy(buf + 12, manifest, length);
    boot_internal_wr32(buf + JOURNAL_END, ~JOURNAL_MAGIC);
    if ((st = erase(s, s->cfg.meta_offset, SECTOR)) != SUF2_OK) return st;
    if ((st = program(s, s->cfg.meta_offset, buf, 2 * PAGE)) != SUF2_OK) return st;

    memset(buf, 0xff, PAGE);
    boot_internal_wr32(buf, COMMIT_MAGIC);
    memcpy(buf + 4, id, 16);
    boot_internal_wr32(buf + 20, ~COMMIT_MAGIC);
    st = program(s, s->cfg.meta_offset + COMMIT_OFFSET, buf, PAGE);
    memset(buf, 0, SECTOR);
    return st;
}

suf2_status_t boot_store_commit(boot_store_t *s, const uint8_t *manifest, uint32_t length,
                                const boot_policy_t *policy, const boot_target_t *target)
{
    if (!s || !manifest || !policy || !target || length > SUF2_MAX_MANIFEST_SIZE) return SUF2_E_ARGUMENT;
    boot_reader_t installed = boot_store_app_reader(s);
    suf2_status_t st = boot_verify_image(manifest, length, policy, target, &installed, NULL);
    return st == SUF2_OK ? write_journal(s, manifest, length) : st;
}

static suf2_status_t copy_regions(boot_store_t *s, const boot_manifest_t *info, const boot_target_t *target,
                                  const boot_reader_t *candidate)
{
    uint8_t *buf = s->scratch.bytes;
    for (uint32_t j = 0; j < info->region_count; j++) {
        uint32_t base = boot_region_start(info, j) - target->execution_base;
        uint32_t len = boot_region_length(info, j);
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

static suf2_status_t preflight_regions(const boot_store_t *s, const boot_manifest_t *info,
                                       const boot_target_t *target)
{
    for (uint32_t j = 0; j < info->region_count; j++) {
        uint32_t start = boot_region_start(info, j), length = boot_region_length(info, j);
        if (start < target->execution_base) return SUF2_E_POLICY_ADDRESS;
        uint32_t base = start - target->execution_base;
        if (base % SECTOR) return SUF2_E_POLICY_ADDRESS;
        if (base > s->cfg.slot_size || length > s->cfg.slot_size - base)
            return SUF2_E_POLICY_SIZE;
        uint64_t sector_end =
            (uint64_t)base + ((uint64_t)length + SECTOR - 1u) / SECTOR * SECTOR;
        if (sector_end > s->cfg.slot_size) return SUF2_E_POLICY_SIZE;
    }
    return SUF2_OK;
}

static suf2_status_t install_regions(boot_store_t *s, const boot_manifest_t *info,
                                     const boot_target_t *target, const boot_reader_t *candidate)
{
    suf2_status_t st = preflight_regions(s, info, target);
    if (st != SUF2_OK) return st;
    if ((st = erase(s, s->cfg.meta_offset, SECTOR)) != SUF2_OK) return st;
    st = copy_regions(s, info, target, candidate);
    if (st != SUF2_OK) {
        memset(s->scratch.bytes, 0, SECTOR);
        return st;
    }
    return st;
}

static suf2_status_t commit_regions(boot_store_t *s, const uint8_t *manifest, uint32_t length,
                                    const boot_manifest_t *info, const boot_target_t *target)
{
    boot_reader_t installed = boot_store_app_reader(s);
    /* Reuse signature evidence only while its signed backing bytes are unchanged. */
    suf2_status_t st = boot_internal_verify_regions(info, target, &installed);
    return st == SUF2_OK ? write_journal(s, manifest, length) : st;
}

suf2_status_t boot_store_install(boot_store_t *s, const uint8_t *manifest, uint32_t length,
                                const boot_policy_t *policy, const boot_target_t *target,
                                const boot_reader_t *candidate)
{
    boot_manifest_t info;
    if (!s || !manifest || !policy || !target || !candidate || !candidate->read) return SUF2_E_ARGUMENT;
    suf2_status_t st = boot_verify_image(manifest, length, policy, target, candidate, &info);
    if (st == SUF2_OK) st = install_regions(s, &info, target, candidate);
    return st == SUF2_OK ? commit_regions(s, manifest, length, &info, target) : st;
}

#ifndef BOOTLOADER_BUILD
suf2_status_t boot_store_finish(boot_store_t *s, boot_session_t *session)
{
    if (!s || !session) return SUF2_E_ARGUMENT;
    boot_manifest_t info;
    suf2_status_t st = boot_verify_candidate(session, &info);
    if (st != SUF2_OK) return st;
    const boot_staging_t *staging = session->cfg.staging;
    const boot_target_t *target = session->cfg.target;
    bool streamed = staging->ctx == s && staging->begin == sink_begin &&
                    staging->write == sink_write && staging->read == app_read;
    if (!streamed) {
        boot_reader_t candidate = {staging->ctx, staging->read};
        st = install_regions(s, &info, target, &candidate);
    }
    return st == SUF2_OK ? commit_regions(s, session->manifest, session->manifest_length, &info, target) : st;
}
#endif

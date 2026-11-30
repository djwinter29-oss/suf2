// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_store.c
 * @brief Transactional NOR-flash application-slot store implementation.
 */
#include "suf2/suf2_store.h"

#include <string.h>

#include "suf2_format.h"

#define SECTOR SUF2_STORE_SECTOR_SIZE
#define PAGE SUF2_STORE_PAGE_SIZE
#define JOURNAL_MAGIC 0x4C4A3253u
#define COMMIT_MAGIC 0x4B4F3253u
#define JOURNAL_VERSION 2u
#define JOURNAL_END (12u + SUF2_MAX_MANIFEST_SIZE)
#define JOURNAL_SIZE (JOURNAL_END + 4u)
#define COMMIT_OFFSET (SECTOR - PAGE)
#define COMMIT_SIZE (4u + 16u + 4u)

_Static_assert(JOURNAL_SIZE <= COMMIT_OFFSET, "journal must not reach the commit page");

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void put32(uint8_t *p, uint32_t v)
{
    for (unsigned i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}

suf2_status_t suf2_store_init(suf2_store_t *s, const suf2_store_config_t *c)
{
    if (!s || !c || !c->read || !c->erase || !c->program || !c->erased_bitmap || !c->slot_size ||
        c->meta_offset % SECTOR || c->app_offset % SECTOR || c->slot_size % SECTOR ||
        c->meta_offset > c->flash_size || SECTOR > c->flash_size - c->meta_offset ||
        c->app_offset < c->meta_offset + SECTOR || c->app_offset > c->flash_size ||
        c->slot_size > c->flash_size - c->app_offset ||
        c->erased_bitmap_size < (c->slot_size / SECTOR + 7u) / 8u)
        return SUF2_E_ARGUMENT;
    s->cfg = *c;
    suf2_store_session_reset(s);
    return SUF2_OK;
}

void suf2_store_session_reset(suf2_store_t *s)
{
    memset(s->cfg.erased_bitmap, 0, s->cfg.erased_bitmap_size);
}

static bool writable(const suf2_store_t *s, uint32_t offset, uint32_t len)
{
    return offset >= s->cfg.meta_offset && len <= s->cfg.flash_size && offset <= s->cfg.flash_size - len;
}

static suf2_status_t erase(suf2_store_t *s, uint32_t offset, uint32_t len)
{
    if (!writable(s, offset, len) || offset % SECTOR || len % SECTOR) return SUF2_E_STORAGE;
    return s->cfg.erase(s->cfg.ctx, offset, len);
}

static suf2_status_t program(suf2_store_t *s, uint32_t offset, const uint8_t *data, uint32_t len)
{
    if (!writable(s, offset, len) || offset % PAGE || len % PAGE) return SUF2_E_STORAGE;
    return s->cfg.program(s->cfg.ctx, offset, data, len);
}

static suf2_status_t app_read(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len)
{
    suf2_store_t *s = ctx;
    if (len > s->cfg.slot_size || offset > s->cfg.slot_size - len) return SUF2_E_STORAGE;
    return s->cfg.read(s->cfg.ctx, s->cfg.app_offset + offset, buf, len);
}

suf2_reader_t suf2_store_app_reader(suf2_store_t *s)
{
    return (suf2_reader_t){.ctx = s, .read = app_read};
}

/* Erasing the meta sector removes the old commit and journal, so nothing boots. */
static suf2_status_t sink_begin(void *ctx)
{
    suf2_store_t *s = ctx;
    return erase(s, s->cfg.meta_offset, SECTOR);
}

/* First touch erases a sector; each page is merged with its current content and programmed. */
static suf2_status_t sink_write(void *ctx, uint32_t offset, const uint8_t *data, uint32_t len)
{
    suf2_store_t *s = ctx;
    uint8_t *buf = s->scratch.bytes;
    if (!len || len > s->cfg.slot_size || offset > s->cfg.slot_size - len) return SUF2_E_STORAGE;
    for (uint32_t done = 0; done < len;) {
        uint32_t pos = offset + done;
        uint32_t sector = pos / SECTOR, page = pos / PAGE * PAGE;
        uint8_t mask = (uint8_t)(1u << (sector % 8));
        if (!(s->cfg.erased_bitmap[sector / 8] & mask)) {
            suf2_status_t st = erase(s, s->cfg.app_offset + sector * SECTOR, SECTOR);
            if (st != SUF2_OK) return st;
            s->cfg.erased_bitmap[sector / 8] |= mask;
        }
        uint32_t in_page = pos - page;
        uint32_t n = PAGE - in_page < len - done ? PAGE - in_page : len - done;
        suf2_status_t st = s->cfg.read(s->cfg.ctx, s->cfg.app_offset + page, buf, PAGE);
        if (st != SUF2_OK) return st;
        memcpy(buf + in_page, data + done, n);
        st = program(s, s->cfg.app_offset + page, buf, PAGE);
        if (st != SUF2_OK) return st;
        done += n;
    }
    return SUF2_OK;
}

suf2_staging_t suf2_store_sink(suf2_store_t *s)
{
    return (suf2_staging_t){.ctx = s, .begin = sink_begin, .write = sink_write, .read = app_read};
}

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

suf2_status_t suf2_store_commit(suf2_store_t *s, const uint8_t *manifest, uint32_t length, const suf2_policy_t *policy)
{
    uint8_t id[16];
    uint8_t *buf = s->scratch.bytes;
    suf2_reader_t installed = suf2_store_app_reader(s);
    if (!s || !manifest || !policy || length > SUF2_MAX_MANIFEST_SIZE) return SUF2_E_ARGUMENT;

    /* Nothing is journaled unless the installed bytes already match the signed regions. */
    suf2_status_t st = suf2_verify_boot(manifest, length, policy, &installed, NULL);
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

static suf2_status_t copy_regions(suf2_store_t *s, const suf2_manifest_t *info, const suf2_policy_t *policy,
                                  const suf2_reader_t *candidate)
{
    uint8_t *buf = s->scratch.bytes;
    for (uint32_t j = 0; j < info->region_count; j++) {
        uint32_t base = info->regions[j].start - policy->execution_base;
        uint32_t len = info->regions[j].length;
        if (base % SECTOR) return SUF2_E_POLICY_ADDRESS;
        if (len > s->cfg.slot_size || base > s->cfg.slot_size - len) return SUF2_E_POLICY_SIZE;
        for (uint32_t off = 0; off < len; off += SECTOR) {
            uint32_t n = len - off < SECTOR ? len - off : SECTOR;
            memset(buf, 0xff, SECTOR);
            suf2_status_t st = candidate->read(candidate->ctx, base + off, buf, n);
            if (st != SUF2_OK) return SUF2_E_STORAGE;
            if ((st = erase(s, s->cfg.app_offset + base + off, SECTOR)) != SUF2_OK) return st;
            if ((st = program(s, s->cfg.app_offset + base + off, buf, SECTOR)) != SUF2_OK) return st;
        }
    }
    return SUF2_OK;
}

suf2_status_t suf2_store_install(suf2_store_t *s, const uint8_t *manifest, uint32_t length,
                                const suf2_policy_t *policy, const suf2_reader_t *candidate)
{
    suf2_manifest_t info;
    if (!s || !manifest || !policy || !candidate || !candidate->read) return SUF2_E_ARGUMENT;
    suf2_status_t st = suf2_verify_stored(manifest, length, policy, candidate, &info);
    if (st != SUF2_OK) return st;
    if ((st = erase(s, s->cfg.meta_offset, SECTOR)) != SUF2_OK) return st;
    st = copy_regions(s, &info, policy, candidate);
    if (st != SUF2_OK) {
        memset(s->scratch.bytes, 0, SECTOR);
        return st;
    }
    return suf2_store_commit(s, manifest, length, policy);
}

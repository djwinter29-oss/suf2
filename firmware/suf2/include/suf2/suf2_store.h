// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_store.h
 * @brief NOR-flash application-slot store API.
 *
 * Reusable application-slot store for NOR flash with 4 KiB erase and 256-byte
 * program units. There is no separate staging area.
 *
 * Two ways to fill the slot:
 *  - Streaming (RP2): suf2_store_sink() is the session staging callback. The
 *    first block invalidates the retained manifest, and each block is
 *    programmed on arrival. A failed transfer leaves the slot unbootable.
 *  - From a verified RAM candidate (ESP32-S3): suf2_store_install() checks the
 *    candidate, invalidates the manifest, copies the regions and commits.
 *
 * Either way, suf2_store_commit() boot-verifies the installed image before it
 * writes the manifest journal and the commit record. Regions must start on a
 * 4 KiB boundary relative to the execution base so an erase never touches a
 * neighbouring region; set the policy's region_alignment to 4096.
 */
#ifndef SUF2_STORE_H
#define SUF2_STORE_H

#include "suf2/suf2.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SUF2_STORE_SECTOR_SIZE 4096u
#define SUF2_STORE_PAGE_SIZE 256u

typedef enum {
    SUF2_META_EMPTY = 0,
    SUF2_META_PENDING,
    SUF2_META_COMMITTED,
} suf2_meta_state_t;

typedef struct {
    void *ctx;
    uint32_t flash_size;
    uint32_t meta_offset;
    uint32_t app_offset;
    uint32_t slot_size;
    suf2_status_t (*read)(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len);
    suf2_status_t (*erase)(void *ctx, uint32_t offset, uint32_t len);
    /* Return success only after confirming that the bytes were programmed. */
    suf2_status_t (*program)(void *ctx, uint32_t offset, const uint8_t *data, uint32_t len);
    uint8_t *erased_bitmap; /* one bit per slot sector */
    uint32_t erased_bitmap_size;
} suf2_store_config_t;

/* Caller-owned state. Use one store per flash layout; do not call concurrently. */
typedef struct {
    suf2_store_config_t cfg;
    union {
        uint64_t align;
        uint8_t bytes[SUF2_STORE_SECTOR_SIZE];
    } scratch;
} suf2_store_t;

/* Validates the layout and buffers. Must succeed before any other call. */
suf2_status_t suf2_store_init(suf2_store_t *store, const suf2_store_config_t *cfg);
/* Forget which slot sectors were erased; call when a receiver session starts. */
void suf2_store_session_reset(suf2_store_t *store);

/* Session staging callback that programs the application slot directly. */
suf2_staging_t suf2_store_sink(suf2_store_t *store);
suf2_reader_t suf2_store_app_reader(suf2_store_t *store);

/* Copy the retained manifest (exact length) for PENDING and COMMITTED. */
suf2_status_t suf2_store_read_meta(suf2_store_t *store, uint8_t manifest[SUF2_MAX_MANIFEST_SIZE],
                                  uint32_t *length, suf2_meta_state_t *state);

/*
 * Boot-verify the manifest and the installed slot, journal the manifest, then
 * write the commit record. Also completes a PENDING journal after power loss.
 */
suf2_status_t suf2_store_commit(suf2_store_t *store, const uint8_t *manifest, uint32_t length,
                               const suf2_policy_t *policy);

/*
 * Install a candidate held in RAM. The manifest and candidate are fully
 * verified before the first destructive operation; `candidate` reads offsets
 * from the policy's execution base.
 */
suf2_status_t suf2_store_install(suf2_store_t *store, const uint8_t *manifest, uint32_t length,
                                const suf2_policy_t *policy, const suf2_reader_t *candidate);

#ifdef __cplusplus
}
#endif
#endif

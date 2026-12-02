// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
#pragma once

#include "update_types.h"

typedef enum { BOOT_STATE_IDLE, BOOT_STATE_COLLECTING, BOOT_STATE_COMPLETE, BOOT_STATE_FAILED } boot_state_t;
typedef enum { BOOT_SECTOR_IGNORED, BOOT_SECTOR_STAGED, BOOT_SECTOR_DUPLICATE, BOOT_SECTOR_REJECTED } boot_sector_result_t;

typedef struct {
    uint32_t target;
    uint16_t useful;
    uint8_t kind, encrypted;
} boot_block_t;

typedef struct {
    const boot_staging_t *staging;
    const boot_policy_t *policy;
    const boot_target_t *target;
    uint8_t *bitmap;
    uint32_t bitmap_size;
    boot_block_t *blocks;
    uint32_t blocks_capacity;
} boot_session_config_t;

/* Demo-owned collection state, not a second opaque library context. */
typedef struct {
    boot_session_config_t cfg;
    suf2_block_policy_t block_policy;
    boot_state_t state;
    suf2_status_t error;
    uint32_t num_blocks, received, manifest_blocks, image_blocks;
    uint64_t image_bytes;
    bool began, verified;
    suf2_package_crypto_session_t crypto;
    uint32_t manifest_length, manifest_covered, manifest_extent;
    uint8_t manifest_cover[(SUF2_MAX_MANIFEST_SIZE + 7u) / 8u];
    uint8_t manifest[SUF2_MAX_MANIFEST_SIZE];
} boot_session_t;

suf2_status_t boot_session_init(boot_session_t *, const boot_session_config_t *);
void boot_session_reset(boot_session_t *);
suf2_status_t boot_session_abort(boot_session_t *, suf2_status_t);
boot_sector_result_t boot_session_write(boot_session_t *, const uint8_t *, suf2_status_t *);
suf2_status_t boot_verify_candidate(boot_session_t *, boot_manifest_t *);

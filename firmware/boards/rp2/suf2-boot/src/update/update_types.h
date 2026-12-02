// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
#pragma once

#include "suf2/suf2.h"

#define BOOT_SESSION_BITMAP_BYTES(count) ((count) / 8u + (((count) % 8u) != 0u))
#define BOOT_STORE_SECTOR_SIZE 4096u
#define BOOT_STORE_PAGE_SIZE 256u

typedef struct {
    const suf2_manifest_region_view_t *regions;
    uint32_t region_count, included_length;
} boot_manifest_t;

typedef struct {
    uint32_t execution_base, max_image_size, region_alignment;
} boot_target_t;

typedef struct {
    uint32_t id;
    uint8_t public_key[SUF2_PUBLIC_KEY_SIZE];
} boot_signing_key_t;

typedef struct {
    uint32_t id;
    uint8_t key[SUF2_AES_KEY_SIZE];
} boot_master_key_t;

typedef struct {
    uint8_t product_name[SUF2_PRODUCT_NAME_SIZE];
    uint32_t family_id, max_regions;
    bool require_encryption;
    bool has_decryption_key;
} boot_policy_t;

typedef struct {
    void *ctx;
    suf2_status_t (*read)(void *, uint32_t, uint8_t *, uint32_t);
} boot_reader_t;

typedef struct {
    void *ctx;
    suf2_status_t (*begin)(void *);
    suf2_status_t (*write)(void *, uint32_t, const uint8_t *, uint32_t);
    suf2_status_t (*read)(void *, uint32_t, uint8_t *, uint32_t);
} boot_staging_t;

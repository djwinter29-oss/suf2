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

typedef suf2_status_t (*boot_profile_check_fn)(void *, const boot_manifest_t *, const boot_target_t *);

typedef struct {
    uint8_t product_name[SUF2_PRODUCT_NAME_SIZE];
    uint32_t family_id, max_regions;
    bool require_encryption;
    const boot_signing_key_t *keys;
    size_t key_count;
    const boot_master_key_t *master_keys;
    size_t master_key_count;
    boot_profile_check_fn profile_check;
    void *profile_ctx;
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

typedef enum { BOOT_META_EMPTY, BOOT_META_PENDING, BOOT_META_COMMITTED } boot_meta_state_t;

typedef struct {
    void *ctx;
    uint32_t flash_size, meta_offset, app_offset, slot_size;
    suf2_status_t (*read)(void *, uint32_t, uint8_t *, uint32_t);
    suf2_status_t (*erase)(void *, uint32_t, uint32_t);
    suf2_status_t (*program)(void *, uint32_t, const uint8_t *, uint32_t);
} boot_store_config_t;

typedef struct {
    boot_store_config_t cfg;
    union {
        uint64_t align;
        uint8_t bytes[BOOT_STORE_SECTOR_SIZE];
    } scratch;
} boot_store_t;

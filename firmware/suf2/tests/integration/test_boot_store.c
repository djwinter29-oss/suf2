// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file test_slot_store.c
 * @brief Retained native regressions for shared demo flash-store behavior.
 */
#include <string.h>

#include "unity.h"
#include "slot_store.h"
#include "mock_suf2_crypto_port.h"
#include "mock_suf2_key_port.h"
#include "update_helpers.h"

TEST_SOURCE_FILE("suf2_format.c")
TEST_SOURCE_FILE("image_check.c")
TEST_SOURCE_FILE("suf2_manifest.c")
TEST_SOURCE_FILE("suf2_session.c")
TEST_SOURCE_FILE("receiver.c")
TEST_SOURCE_FILE("slot_store.c")

#define BASE 0x10020000u

static uint8_t flash[3 * BOOT_STORE_SECTOR_SIZE];
static boot_store_t store;
static boot_store_config_t cfg;
static bool read_failure;
static unsigned erases;
static unsigned profile_calls;
static const uint8_t region_digest[SUF2_DIGEST_SIZE] = {[0] = 0x9a, [31] = 0x9b};

static suf2_status_t read_flash(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len)
{
    (void)ctx;
    if (read_failure || len > sizeof flash || offset > sizeof flash - len) return SUF2_E_STORAGE;
    memcpy(buf, flash + offset, len);
    return SUF2_OK;
}

static suf2_status_t erase_flash(void *ctx, uint32_t offset, uint32_t len)
{
    (void)ctx;
    if (len > sizeof flash || offset > sizeof flash - len) return SUF2_E_STORAGE;
    memset(flash + offset, 0xff, len);
    erases++;
    return SUF2_OK;
}

static suf2_status_t program_flash(void *ctx, uint32_t offset, const uint8_t *data, uint32_t len)
{
    (void)ctx;
    if (len > sizeof flash || offset > sizeof flash - len) return SUF2_E_STORAGE;
    for (uint32_t i = 0; i < len; i++) {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(data[i], flash[offset + i] & data[i], "program may only clear bits");
        flash[offset + i] &= data[i];
    }
    return SUF2_OK;
}

void setUp(void)
{
    memset(flash, 0xff, sizeof flash);
    read_failure = false;
    erases = 0;
    profile_calls = 0;
    cfg = (boot_store_config_t){
        .flash_size = sizeof flash, .meta_offset = 0, .app_offset = 4096, .slot_size = 2 * 4096,
        .read = read_flash, .erase = erase_flash, .program = program_flash,
    };
    TEST_ASSERT_EQUAL(SUF2_OK, boot_store_init(&store, &cfg));
}

void tearDown(void) {}

void test_store_rejects_bad_layouts(void)
{
    boot_store_config_t invalid = cfg;
    invalid.slot_size = 3 * 4096; /* runs past the end of flash */
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, boot_store_init(&store, &invalid));
    invalid = cfg;
    invalid.app_offset = 0; /* overlaps metadata */
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, boot_store_init(&store, &invalid));
    invalid = cfg;
    invalid.meta_offset = UINT32_MAX - 4095u;
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, boot_store_init(&store, &invalid));
}

void test_sink_begin_removes_the_old_commit_record(void)
{
    flash[0] = 0x12;
    flash[4096 - 1] = 0x34;
    boot_staging_t sink = boot_store_sink(&store);
    TEST_ASSERT_EQUAL(SUF2_OK, sink.begin(sink.ctx));
    TEST_ASSERT_EQUAL_HEX8(0xff, flash[0]);
    TEST_ASSERT_EQUAL_HEX8(0xff, flash[4096 - 1]);
}

void test_sink_merges_partial_pages_without_erasing_unmodified_sectors(void)
{
    uint8_t a[300], b[300], readback[600];
    memset(a, 0x5a, sizeof a);
    memset(b, 0xa5, sizeof b);
    boot_staging_t sink = boot_store_sink(&store);
    TEST_ASSERT_EQUAL(SUF2_OK, sink.write(sink.ctx, 0, a, sizeof a));
    TEST_ASSERT_EQUAL(SUF2_OK, sink.write(sink.ctx, 300, b, sizeof b)); /* shares page 1 with the tail of a */
    TEST_ASSERT_EQUAL_UINT32(0, erases);
    TEST_ASSERT_EQUAL(SUF2_OK, sink.read(sink.ctx, 0, readback, sizeof readback));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(a, readback, sizeof a);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(b, readback + 300, sizeof b);
    TEST_ASSERT_EQUAL_UINT32(0, erases);
    TEST_ASSERT_EQUAL(SUF2_OK, sink.write(sink.ctx, 4090, a, 20));
    TEST_ASSERT_EQUAL_UINT32(0, erases);
    TEST_ASSERT_EQUAL(SUF2_OK, sink.write(sink.ctx, 700, a, 1));
    TEST_ASSERT_EQUAL_UINT32(0, erases);
}

void test_sink_sector_update_preserves_unwritten_bytes_across_erase(void)
{
    uint8_t first[] = {0xff, 0x55, 0xa5};
    uint8_t second[] = {0xf0, 0x0f};
    boot_staging_t sink = boot_store_sink(&store);
    memset(flash + cfg.app_offset, 0x00, BOOT_STORE_SECTOR_SIZE);

    TEST_ASSERT_EQUAL(SUF2_OK, sink.write(sink.ctx, 128, first, sizeof first));
    TEST_ASSERT_EQUAL_UINT32(1, erases);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(first, flash + cfg.app_offset + 128, sizeof first);
    TEST_ASSERT_EQUAL_HEX8(0x00, flash[cfg.app_offset + 127]);
    TEST_ASSERT_EQUAL_HEX8(0x00, flash[cfg.app_offset + 131]);

    TEST_ASSERT_EQUAL(SUF2_OK, sink.write(sink.ctx, 256, second, sizeof second));
    TEST_ASSERT_EQUAL_UINT32(2, erases);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(first, flash + cfg.app_offset + 128, sizeof first);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(second, flash + cfg.app_offset + 256, sizeof second);
    TEST_ASSERT_EQUAL_HEX8(0x00, flash[cfg.app_offset + 255]);
    TEST_ASSERT_EQUAL_HEX8(0x00, flash[cfg.app_offset + 258]);
}

void test_sink_rejects_access_outside_the_slot(void)
{
    uint8_t data[8] = {0};
    boot_staging_t sink = boot_store_sink(&store);
    TEST_ASSERT_EQUAL(SUF2_E_STORAGE, sink.write(sink.ctx, cfg.slot_size - 4, data, sizeof data));
    TEST_ASSERT_EQUAL(SUF2_E_STORAGE, sink.write(sink.ctx, 0, data, 0));
    TEST_ASSERT_EQUAL(SUF2_E_STORAGE, sink.read(sink.ctx, cfg.slot_size, data, 1));
    TEST_ASSERT_EQUAL_UINT32(0, erases);
}

void test_commit_rejects_null_store_before_reading_store_state(void)
{
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, boot_store_commit(NULL, NULL, 0, NULL, NULL));
}

void test_metadata_read_failure_is_reported_to_the_caller(void)
{
    uint8_t manifest[SUF2_MAX_MANIFEST_SIZE];
    uint32_t length;
    boot_meta_state_t state;
    read_failure = true;
    TEST_ASSERT_EQUAL(SUF2_E_STORAGE, boot_store_read_meta(&store, manifest, &length, &state));
}

void test_erased_metadata_reads_as_empty(void)
{
    uint8_t manifest[SUF2_MAX_MANIFEST_SIZE];
    uint32_t length = 99;
    boot_meta_state_t state = BOOT_META_COMMITTED;
    TEST_ASSERT_EQUAL(SUF2_OK, boot_store_read_meta(&store, manifest, &length, &state));
    TEST_ASSERT_EQUAL(BOOT_META_EMPTY, state);
    TEST_ASSERT_EQUAL_UINT32(0, length);
}

static void expect_hash(unsigned updates, const uint8_t *digest)
{
    suf2_sha256_start_ExpectAnyArgsAndReturn(SUF2_OK);
    for (unsigned i = 0; i < updates; i++) suf2_sha256_update_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_finish_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_finish_ReturnArrayThruPtr_digest(digest, SUF2_DIGEST_SIZE);
}

static void single_region_manifest(uint8_t manifest[SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE])
{
    memset(manifest, 0, SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE);
    memcpy(manifest, "SUF2", 4);
    memcpy(manifest + 4, "unit", 4);
    memcpy(manifest + 32, "c", 1);
    manifest[16] = 1;
    manifest[20] = 1;
    manifest[52] = 0x78;
    manifest[53] = 0x56;
    manifest[54] = 0x34;
    manifest[55] = 0x12;
    manifest[56] = BASE >> 0;
    manifest[57] = BASE >> 8;
    manifest[58] = BASE >> 16;
    manifest[59] = BASE >> 24;
    manifest[60] = 17;
    memcpy(manifest + 64, region_digest, sizeof region_digest);
    manifest[SUF2_MANIFEST_HEADER_SIZE + SUF2_REGION_ENTRY_SIZE + 31] = 1; /* r */
    manifest[SUF2_MANIFEST_HEADER_SIZE + SUF2_REGION_ENTRY_SIZE + 63] = 1; /* s */
}

static void expect_boot_verification(void)
{
    static const uint8_t any[SUF2_DIGEST_SIZE];
    suf2_get_public_key_ExpectAnyArgsAndReturn(SUF2_KEY_OK);
    expect_hash(2, any);
    suf2_p256_verify_ExpectAnyArgsAndReturn(SUF2_OK);
    expect_hash(1, region_digest);
}

static suf2_status_t require_one_base_region(void *ctx, const boot_manifest_t *info,
                                             const boot_target_t *target)
{
    (void)ctx;
    profile_calls++;
    return info->region_count == 1 && boot_region_start(info, 0) == target->execution_base
               ? SUF2_OK
               : SUF2_E_POLICY_ADDRESS;
}

typedef struct {
    const uint8_t *bytes;
    uint32_t size;
} candidate_image_t;

static suf2_status_t candidate_read(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len)
{
    const candidate_image_t *candidate = ctx;
    if (len > candidate->size || offset > candidate->size - len) return SUF2_E_STORAGE;
    memcpy(buf, candidate->bytes + offset, len);
    return SUF2_OK;
}

static void put32(uint8_t *dst, uint32_t value)
{
    for (unsigned i = 0; i < 4; i++) dst[i] = (uint8_t)(value >> (8u * i));
}

static void two_region_manifest(uint8_t manifest[SUF2_MANIFEST_FIXED_SIZE + 2 * SUF2_REGION_ENTRY_SIZE])
{
    memset(manifest, 0, SUF2_MANIFEST_FIXED_SIZE + 2 * SUF2_REGION_ENTRY_SIZE);
    memcpy(manifest, "SUF2", 4);
    memcpy(manifest + 4, "unit", 4);
    memcpy(manifest + 32, "c", 1);
    put32(manifest + 16, 1);
    put32(manifest + 20, 2);
    put32(manifest + 52, 0x12345678);
    put32(manifest + SUF2_MANIFEST_HEADER_SIZE, BASE);
    put32(manifest + SUF2_MANIFEST_HEADER_SIZE + 4, 16);
    memcpy(manifest + SUF2_MANIFEST_HEADER_SIZE + 8, region_digest, sizeof region_digest);
    put32(manifest + SUF2_MANIFEST_HEADER_SIZE + SUF2_REGION_ENTRY_SIZE, BASE + 0x2000);
    put32(manifest + SUF2_MANIFEST_HEADER_SIZE + SUF2_REGION_ENTRY_SIZE + 4, 16);
    memcpy(manifest + SUF2_MANIFEST_HEADER_SIZE + SUF2_REGION_ENTRY_SIZE + 8,
           region_digest, sizeof region_digest);
    manifest[SUF2_MANIFEST_FIXED_SIZE + 2 * SUF2_REGION_ENTRY_SIZE - SUF2_SIGNATURE_SIZE + 31] = 1;
    manifest[SUF2_MANIFEST_FIXED_SIZE + 2 * SUF2_REGION_ENTRY_SIZE - 1] = 1;
}

void test_install_preserves_bytes_after_a_partial_region_sector(void)
{
    uint8_t manifest[SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE];
    uint8_t candidate_bytes[17];
    static const uint8_t id_digest[SUF2_DIGEST_SIZE] = {1, 2, 3};
    for (uint32_t i = 0; i < sizeof candidate_bytes; i++) candidate_bytes[i] = (uint8_t)(i * 13u + 1u);
    memset(flash + cfg.app_offset, 0x00, BOOT_STORE_SECTOR_SIZE);
    const candidate_image_t candidate_image = {.bytes = candidate_bytes, .size = sizeof candidate_bytes};
    const boot_reader_t candidate = {.ctx = (void *)&candidate_image, .read = candidate_read};
    const boot_signing_key_t signing = {.id = 1};
    const boot_policy_t policy = {
        .product_name = "unit", .family_id = 0x12345678, .max_regions = 1,
        .keys = &signing, .key_count = 1,
        .profile_check = require_one_base_region,
    };
    const boot_target_t target = {
        .execution_base = BASE, .max_image_size = BOOT_STORE_SECTOR_SIZE, .region_alignment = BOOT_STORE_SECTOR_SIZE,
    };
    single_region_manifest(manifest);
    put32(manifest + 60, sizeof candidate_bytes);

    expect_boot_verification();
    expect_hash(1, region_digest);
    expect_hash(1, id_digest);
    TEST_ASSERT_EQUAL(SUF2_OK,
                      boot_store_install(&store, manifest, sizeof manifest, &policy, &target, &candidate));
    TEST_ASSERT_EQUAL_UINT32(1, profile_calls);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(candidate_bytes, flash + cfg.app_offset, sizeof candidate_bytes);
    for (uint32_t i = sizeof candidate_bytes; i < BOOT_STORE_SECTOR_SIZE; i++)
        TEST_ASSERT_EQUAL_HEX8(0x00, flash[cfg.app_offset + i]);
}

void test_install_preflights_every_region_before_invalidating_metadata(void)
{
    uint8_t manifest[SUF2_MANIFEST_FIXED_SIZE + 2 * SUF2_REGION_ENTRY_SIZE];
    uint8_t candidate_bytes[0x3000];
    uint8_t flash_before[sizeof flash];
    static const uint8_t any[SUF2_DIGEST_SIZE];
    memset(candidate_bytes, 0x5a, sizeof candidate_bytes);
    memcpy(flash_before, flash, sizeof flash);
    const candidate_image_t candidate_image = {.bytes = candidate_bytes, .size = sizeof candidate_bytes};
    const boot_reader_t candidate = {.ctx = (void *)&candidate_image, .read = candidate_read};
    const boot_signing_key_t signing = {.id = 1};
    const boot_policy_t policy = {
        .product_name = "unit", .family_id = 0x12345678, .max_regions = 2,
        .keys = &signing, .key_count = 1,
    };
    const boot_target_t target = {
        .execution_base = BASE, .max_image_size = sizeof candidate_bytes,
        .region_alignment = BOOT_STORE_SECTOR_SIZE,
    };
    two_region_manifest(manifest);

    suf2_get_public_key_ExpectAnyArgsAndReturn(SUF2_KEY_OK);
    expect_hash(2, any);
    suf2_p256_verify_ExpectAnyArgsAndReturn(SUF2_OK);
    expect_hash(1, region_digest);
    expect_hash(1, region_digest);
    TEST_ASSERT_EQUAL(SUF2_E_POLICY_SIZE,
                      boot_store_install(&store, manifest, sizeof manifest, &policy, &target, &candidate));
    TEST_ASSERT_EQUAL_UINT32(0, erases);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(flash_before, flash, sizeof flash);
}

void test_commit_journals_only_after_the_installed_image_verifies(void)
{
    uint8_t manifest[SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE], read_back[SUF2_MAX_MANIFEST_SIZE];
    static const uint8_t id_digest[SUF2_DIGEST_SIZE] = {1, 2, 3};
    const boot_signing_key_t signing = {.id = 1};
    const boot_policy_t policy = {.product_name = "unit", .family_id = 0x12345678,
        .max_regions = 1, .keys = &signing, .key_count = 1};
    const boot_target_t target = {.execution_base = BASE, .max_image_size = 8192,
        .region_alignment = 4096};
    uint32_t length;
    boot_meta_state_t state;
    single_region_manifest(manifest);
    expect_boot_verification();
    expect_hash(1, id_digest);
    TEST_ASSERT_EQUAL(SUF2_OK, boot_store_commit(&store, manifest, sizeof manifest, &policy, &target));
    expect_hash(1, id_digest);
    TEST_ASSERT_EQUAL(SUF2_OK, boot_store_read_meta(&store, read_back, &length, &state));
    TEST_ASSERT_EQUAL(BOOT_META_COMMITTED, state);
    TEST_ASSERT_EQUAL_UINT32(sizeof manifest, length);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(manifest, read_back, sizeof manifest);
}

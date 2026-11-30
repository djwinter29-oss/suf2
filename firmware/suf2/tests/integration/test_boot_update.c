// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file test_suf2.c
 * @brief Retained native regressions for shared demo reception and verification.
 */
#include <string.h>

#include "unity.h"
#include "image_check.h"
#include "receiver.h"
#include "mock_suf2_crypto_port.h"
#include "mock_suf2_key_port.h"
#include "update_helpers.h"

TEST_SOURCE_FILE("suf2_format.c")
TEST_SOURCE_FILE("image_check.c")
TEST_SOURCE_FILE("suf2_manifest.c")
TEST_SOURCE_FILE("suf2_session.c")
TEST_SOURCE_FILE("receiver.c")

#define BASE 0x10020000u

static uint8_t manifest[SUF2_MANIFEST_FIXED_SIZE + 2 * SUF2_REGION_ENTRY_SIZE];

static void put32(uint8_t *p, uint32_t value)
{
    for (unsigned i = 0; i < 4; i++) p[i] = (uint8_t)(value >> (8 * i));
}

static void set_region(unsigned index, uint32_t start, uint32_t length)
{
    uint8_t *entry = manifest + SUF2_MANIFEST_HEADER_SIZE + SUF2_REGION_ENTRY_SIZE * index;
    put32(entry, start);
    put32(entry + 4, length);
}

/* A structurally valid two-region manifest. */
void setUp(void)
{
    memset(manifest, 0, sizeof manifest);
    memcpy(manifest, "SUF2", 4);
    memcpy(manifest + 4, "unit test", 9);
    memcpy(manifest + 32, "creator", 7);
    put32(manifest + 20, 2);
    put32(manifest + 52, 0x12345678);
    set_region(0, BASE, 100);
    set_region(1, BASE + 0x2000, 50);
}

void tearDown(void) {}

static void expect_manifest_signature(void)
{
    suf2_get_public_key_ExpectAnyArgsAndReturn(SUF2_KEY_OK);
    suf2_sha256_start_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_update_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_update_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_finish_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_p256_verify_ExpectAnyArgsAndReturn(SUF2_OK);
}

void test_target_window_accepts_multiple_regions_and_rejects_one_outside(void)
{
    const boot_signing_key_t signing = {.id = 1};
    boot_policy_t policy = {
        .family_id = 0x12345678, .max_regions = 2, .keys = &signing, .key_count = 1,
    };
    boot_target_t target = {.execution_base = BASE, .max_image_size = 0x2032, .region_alignment = 1};
    boot_manifest_t parsed;
    memcpy(policy.product_name, manifest + 4, SUF2_PRODUCT_NAME_SIZE);
    put32(manifest + 16, signing.id);
    manifest[sizeof manifest - SUF2_SIGNATURE_SIZE + 31] = 1;
    manifest[sizeof manifest - 1] = 1;

    expect_manifest_signature();
    TEST_ASSERT_EQUAL(SUF2_OK, boot_internal_verify_manifest(manifest, sizeof manifest, &policy, &target, &parsed));
    TEST_ASSERT_EQUAL_UINT32(2, parsed.region_count);

    target.max_image_size--;
    expect_manifest_signature();
    TEST_ASSERT_EQUAL(SUF2_E_POLICY_ADDRESS,
                      boot_internal_verify_manifest(manifest, sizeof manifest, &policy, &target, &parsed));
}

void test_target_configuration_rejects_empty_or_wrapping_windows(void)
{
    const boot_policy_t policy = {.max_regions = 1};
    boot_target_t target = {.execution_base = BASE, .max_image_size = 1};
    TEST_ASSERT_EQUAL(SUF2_OK, boot_internal_check_policy_arguments(&policy, &target));

    target.max_image_size = 0;
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, boot_internal_check_policy_arguments(&policy, &target));

    target.execution_base = UINT32_MAX;
    target.max_image_size = 2;
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, boot_internal_check_policy_arguments(&policy, &target));
}

void test_policy_rejects_duplicate_or_zero_key_identifiers(void)
{
    const boot_signing_key_t signing[] = {{.id = 1}, {.id = 1}};
    const boot_master_key_t masters[] = {{.id = 2}, {.id = 2}};
    const boot_target_t target = {.execution_base = BASE, .max_image_size = 1};
    boot_policy_t policy = {.max_regions = 1, .keys = signing, .key_count = 2};
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, boot_internal_check_policy_arguments(&policy, &target));

    policy.keys = NULL;
    policy.key_count = 0;
    policy.master_keys = masters;
    policy.master_key_count = 2;
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, boot_internal_check_policy_arguments(&policy, &target));

    const boot_signing_key_t zero_id = {.id = 0};
    policy.keys = &zero_id;
    policy.key_count = 1;
    policy.master_keys = NULL;
    policy.master_key_count = 0;
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, boot_internal_check_policy_arguments(&policy, &target));
}

typedef struct {
    uint32_t expected_regions;
    unsigned calls;
} profile_test_context_t;

static suf2_status_t check_test_profile(void *ctx, const boot_manifest_t *info, const boot_target_t *target)
{
    profile_test_context_t *profile = ctx;
    profile->calls++;
    if (info->region_count != profile->expected_regions) return SUF2_E_POLICY_SIZE;
    if (boot_region_start(info, 0) != target->execution_base ||
        (info->region_count > 1 && boot_region_start(info, 1) != target->execution_base + 0x2000))
        return SUF2_E_POLICY_ADDRESS;
    return SUF2_OK;
}

void test_profile_callback_applies_to_authenticated_manifest_validation(void)
{
    const boot_signing_key_t signing = {.id = 1};
    profile_test_context_t profile = {.expected_regions = 2};
    boot_policy_t policy = {
        .family_id = 0x12345678, .max_regions = 2, .keys = &signing, .key_count = 1,
        .profile_check = check_test_profile, .profile_ctx = &profile,
    };
    boot_target_t target = {.execution_base = BASE, .max_image_size = 0x2032, .region_alignment = 1};
    boot_manifest_t parsed;
    memcpy(policy.product_name, manifest + 4, SUF2_PRODUCT_NAME_SIZE);
    put32(manifest + 16, signing.id);
    manifest[sizeof manifest - SUF2_SIGNATURE_SIZE + 31] = 1;
    manifest[sizeof manifest - 1] = 1;

    expect_manifest_signature();
    TEST_ASSERT_EQUAL(SUF2_OK, boot_internal_verify_manifest(manifest, sizeof manifest, &policy, &target, &parsed));
    TEST_ASSERT_EQUAL_UINT32(1, profile.calls);

    profile.expected_regions = 1;
    expect_manifest_signature();
    TEST_ASSERT_EQUAL(SUF2_E_POLICY_SIZE,
                      boot_internal_verify_manifest(manifest, sizeof manifest, &policy, &target, &parsed));
    TEST_ASSERT_EQUAL_UINT32(2, profile.calls);
}

void test_package_id_returns_first_sixteen_digest_bytes(void)
{
    uint8_t digest[SUF2_DIGEST_SIZE], id[16];
    for (unsigned i = 0; i < sizeof digest; i++) digest[i] = (uint8_t)(i + 1);
    suf2_sha256_start_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_update_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_finish_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_finish_ReturnArrayThruPtr_digest(digest, sizeof digest);
    TEST_ASSERT_EQUAL(SUF2_OK, boot_package_id(manifest, sizeof manifest, id));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(digest, id, sizeof id);
}

void test_failed_hash_update_still_releases_context_and_preserves_output(void)
{
    uint8_t id[16], unchanged[16];
    memset(id, 0xa5, sizeof id);
    memcpy(unchanged, id, sizeof id);
    suf2_sha256_start_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_update_ExpectAnyArgsAndReturn(SUF2_E_CRYPTO_BACKEND);
    suf2_sha256_finish_ExpectAnyArgsAndReturn(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_E_CRYPTO_BACKEND, boot_package_id(manifest, sizeof manifest, id));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(unchanged, id, sizeof id);
}

static suf2_status_t failed_read(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len)
{
    (void)ctx; (void)offset; (void)buf; (void)len;
    return SUF2_E_STORAGE;
}

void test_hash_reader_failure_is_not_reported_as_a_valid_digest(void)
{
    boot_reader_t reader = {.read = failed_read};
    uint8_t digest[SUF2_DIGEST_SIZE];
    suf2_sha256_start_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_finish_ExpectAnyArgsAndReturn(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_E_STORAGE, boot_internal_hash_range(&reader, 0, 1, digest));
}

/* ---- Receiver session with mocked crypto ------------------------------- */

static uint8_t staged[512];
static unsigned staged_writes;
static bool stage_read_failure;

static suf2_status_t stage_write(void *ctx, uint32_t offset, const uint8_t *data, uint32_t len)
{
    (void)ctx;
    if (offset > sizeof staged || len > sizeof staged - offset) return SUF2_E_STORAGE;
    memcpy(staged + offset, data, len);
    staged_writes++;
    return SUF2_OK;
}

static suf2_status_t stage_read(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len)
{
    (void)ctx;
    if (stage_read_failure) return SUF2_E_STORAGE;
    if (offset > sizeof staged || len > sizeof staged - offset) return SUF2_E_STORAGE;
    memcpy(buf, staged + offset, len);
    return SUF2_OK;
}

static const uint8_t salt[SUF2_SALT_SIZE] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
static const boot_master_key_t master = {.id = 3, .key = {[0] = 0x42, [31] = 0x24}};
static const uint8_t derived[SUF2_AES_KEY_SIZE] = {[0] = 0xd0, [31] = 0xd1};

static boot_policy_t policy;
static boot_target_t target;
static boot_staging_t staging = {.write = stage_write, .read = stage_read};
static uint8_t bitmap[1];
static boot_block_t descriptors[8];
static boot_session_t session;

static void start_session(void)
{
    policy = (boot_policy_t){.family_id = 0x12345678, .max_regions = 1,
        .master_keys = &master, .master_key_count = 1};
    target = (boot_target_t){.execution_base = BASE, .max_image_size = sizeof staged};
    const boot_session_config_t config = {
        .staging = &staging, .policy = &policy, .target = &target,
        .bitmap = bitmap, .bitmap_size = sizeof bitmap,
        .blocks = descriptors, .blocks_capacity = 8,
    };
    memset(bitmap, 0, sizeof bitmap);
    memset(staged, 0x55, sizeof staged);
    staged_writes = 0;
    stage_read_failure = false;
    TEST_ASSERT_EQUAL(SUF2_OK, boot_session_init(&session, &config));
}

void test_session_abort_retains_failure_and_revokes_verification(void)
{
    start_session();
    session.verified = true;
    TEST_ASSERT_EQUAL(SUF2_OK, boot_session_abort(&session, SUF2_E_STORAGE));
    TEST_ASSERT_EQUAL(BOOT_STATE_FAILED, session.state);
    TEST_ASSERT_EQUAL(SUF2_E_STORAGE, session.error);
    TEST_ASSERT_FALSE(session.verified);
}

/* An encrypted 17-byte image block: index `no` of `total`, at BASE. */
static void encrypted_block(uint8_t block[SUF2_BLOCK_SIZE], uint32_t no, uint32_t total)
{
    memset(block, 0, SUF2_BLOCK_SIZE);
    put32(block, SUF2_MAGIC_START0);
    put32(block + 4, SUF2_MAGIC_START1);
    put32(block + 8, SUF2_BLOCK_FLAGS);
    put32(block + 12, BASE);
    put32(block + 16, 64);
    put32(block + 20, no);
    put32(block + 24, total);
    put32(block + 28, 0x12345678);
    put32(block + 32, 17);
    put32(block + 36, SUF2_TRANSPORT_IMAGE_ENCRYPTED);
    put32(block + 40, master.id);
    memcpy(block + 44, salt, sizeof salt);
    memset(block + 60, 0x77, 16);
    memset(block + SUF2_CONTENT_OFFSET, 0xaa, 17);
    put32(block + 508, SUF2_MAGIC_END);
}

static void plaintext_block(uint8_t block[SUF2_BLOCK_SIZE], uint32_t no, uint32_t total,
                            const uint8_t *content, uint32_t useful)
{
    memset(block, 0, SUF2_BLOCK_SIZE);
    put32(block, SUF2_MAGIC_START0);
    put32(block + 4, SUF2_MAGIC_START1);
    put32(block + 8, SUF2_BLOCK_FLAGS);
    put32(block + 12, BASE);
    put32(block + 16, 4u * ((SUF2_ENVELOPE_SIZE + useful + 3u) / 4u));
    put32(block + 20, no);
    put32(block + 24, total);
    put32(block + 28, 0x12345678);
    put32(block + 32, useful);
    put32(block + 36, SUF2_TRANSPORT_IMAGE);
    memcpy(block + SUF2_CONTENT_OFFSET, content, useful);
    put32(block + 508, SUF2_MAGIC_END);
}

static void expect_derivation(void)
{
    suf2_get_encryption_key_ExpectWithArrayAndReturn(master.id, salt, sizeof salt, NULL, 0, SUF2_KEY_OK);
    suf2_get_encryption_key_IgnoreArg_package_key();
    suf2_get_encryption_key_ReturnArrayThruPtr_package_key(derived, sizeof derived);
}

static void expect_decryption(const uint8_t block[SUF2_BLOCK_SIZE], uint32_t no, suf2_status_t tag_result)
{
    static uint8_t aad[68], nonce[12];
    memset(aad, 0, sizeof aad);
    memset(nonce, 0, sizeof nonce);
    static const uint8_t plain[16] = {[0] = 0x33, [15] = 0x34}, tail[1] = {0x44};
    static uint32_t written, final_written;
    written = sizeof plain;
    final_written = sizeof tail;
    memcpy(aad, "SUF2-PACKAGE-BLOCK-AEAD", 24);
    put32(aad + 24, 0x12345678);
    put32(aad + 28, SUF2_TRANSPORT_IMAGE_ENCRYPTED);
    put32(aad + 32, master.id);
    put32(aad + 36, 2);
    put32(aad + 40, no);
    put32(aad + 44, BASE);
    put32(aad + 48, 17);
    memcpy(aad + 52, salt, sizeof salt);
    put32(nonce, no);
    (void)block;
    suf2_gcm_start_ExpectWithArrayAndReturn(NULL, 0, derived, sizeof derived, nonce, sizeof nonce, aad,
                                            sizeof aad, sizeof aad, SUF2_OK);
    suf2_gcm_start_IgnoreArg_ctx();
    suf2_gcm_update_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_gcm_update_ReturnArrayThruPtr_output(plain, sizeof plain);
    suf2_gcm_update_ReturnThruPtr_written(&written);
    suf2_gcm_finish_ExpectAnyArgsAndReturn(tag_result);
    suf2_gcm_finish_ReturnArrayThruPtr_output(tail, sizeof tail);
    suf2_gcm_finish_ReturnThruPtr_written(&final_written);
}

void test_decryption_binds_the_block_header_and_stages_authenticated_plaintext(void)
{
    uint8_t block[SUF2_BLOCK_SIZE];
    suf2_status_t reported;
    start_session();
    encrypted_block(block, 1, 2);
    expect_derivation();
    expect_decryption(block, 1, SUF2_OK);
    TEST_ASSERT_EQUAL(BOOT_SECTOR_STAGED, boot_session_write(&session, block, &reported));
    TEST_ASSERT_EQUAL_UINT32(1, staged_writes);
    TEST_ASSERT_EQUAL_HEX8(0x33, staged[0]);
    TEST_ASSERT_EQUAL_HEX8(0x34, staged[15]);
    TEST_ASSERT_EQUAL_HEX8(0x44, staged[16]);
    TEST_ASSERT_EQUAL_HEX8(0x55, staged[17]);
}

void test_identical_encrypted_duplicate_is_reauthenticated_and_read_back(void)
{
    uint8_t block[SUF2_BLOCK_SIZE];
    suf2_status_t reported;
    start_session();
    encrypted_block(block, 1, 2);
    expect_derivation();
    expect_decryption(block, 1, SUF2_OK);
    TEST_ASSERT_EQUAL(BOOT_SECTOR_STAGED, boot_session_write(&session, block, &reported));

    expect_decryption(block, 1, SUF2_OK);
    TEST_ASSERT_EQUAL(BOOT_SECTOR_DUPLICATE, boot_session_write(&session, block, &reported));
    TEST_ASSERT_EQUAL(SUF2_OK, reported);
    TEST_ASSERT_EQUAL_UINT32(1, staged_writes);
}

void test_identical_plaintext_duplicate_is_accepted_by_readback(void)
{
    uint8_t content[300];
    uint8_t block[SUF2_BLOCK_SIZE];
    suf2_status_t reported;
    for (size_t i = 0; i < sizeof content; i++) content[i] = (uint8_t)i;
    start_session();
    plaintext_block(block, 1, 2, content, sizeof content);
    TEST_ASSERT_EQUAL(BOOT_SECTOR_STAGED, boot_session_write(&session, block, &reported));

    TEST_ASSERT_EQUAL(BOOT_SECTOR_DUPLICATE, boot_session_write(&session, block, &reported));
    TEST_ASSERT_EQUAL(SUF2_OK, reported);
    TEST_ASSERT_EQUAL_UINT32(1, staged_writes);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(content, staged, sizeof content);
}

void test_conflicting_duplicate_is_rejected_by_authenticated_readback(void)
{
    static const uint8_t content[17] = {1, 2, 3};
    uint8_t block[SUF2_BLOCK_SIZE], changed[SUF2_BLOCK_SIZE];
    suf2_status_t reported;
    start_session();
    plaintext_block(block, 1, 2, content, sizeof content);
    TEST_ASSERT_EQUAL(BOOT_SECTOR_STAGED, boot_session_write(&session, block, &reported));

    memcpy(changed, block, sizeof changed);
    changed[SUF2_CONTENT_OFFSET] ^= 1;
    TEST_ASSERT_EQUAL(BOOT_SECTOR_REJECTED, boot_session_write(&session, changed, &reported));
    TEST_ASSERT_EQUAL(SUF2_E_CONFLICTING_DUPLICATE, reported);
    TEST_ASSERT_EQUAL_UINT32(1, staged_writes);
}

void test_duplicate_readback_failure_fails_the_session(void)
{
    static const uint8_t content[17] = {1, 2, 3};
    uint8_t block[SUF2_BLOCK_SIZE];
    suf2_status_t reported;
    start_session();
    plaintext_block(block, 1, 2, content, sizeof content);
    TEST_ASSERT_EQUAL(BOOT_SECTOR_STAGED, boot_session_write(&session, block, &reported));

    stage_read_failure = true;
    TEST_ASSERT_EQUAL(BOOT_SECTOR_REJECTED, boot_session_write(&session, block, &reported));
    TEST_ASSERT_EQUAL(SUF2_E_STORAGE, reported);
    TEST_ASSERT_EQUAL_UINT32(1, staged_writes);
    TEST_ASSERT_EQUAL(BOOT_STATE_FAILED, session.state);
}

void test_failed_tag_never_releases_plaintext_and_keeps_the_session_failed(void)
{
    uint8_t block[SUF2_BLOCK_SIZE];
    suf2_status_t reported;
    start_session();
    encrypted_block(block, 1, 2);
    expect_derivation();
    expect_decryption(block, 1, SUF2_E_GCM_TAG);
    TEST_ASSERT_EQUAL(BOOT_SECTOR_REJECTED, boot_session_write(&session, block, &reported));
    TEST_ASSERT_EQUAL(SUF2_E_GCM_TAG, reported);
    TEST_ASSERT_EQUAL(BOOT_STATE_FAILED, session.state);
    TEST_ASSERT_EQUAL_UINT32(0, staged_writes);
    TEST_ASSERT_EQUAL_HEX8(0x55, staged[0]);
    /* Later blocks are reported and dropped, and K_pkg is not derived again. */
    encrypted_block(block, 0, 2);
    TEST_ASSERT_EQUAL(BOOT_SECTOR_REJECTED, boot_session_write(&session, block, &reported));
    TEST_ASSERT_EQUAL(SUF2_E_SESSION_FAILED, reported);
}

void test_package_key_is_derived_once_for_the_whole_session(void)
{
    uint8_t first[SUF2_BLOCK_SIZE], second[SUF2_BLOCK_SIZE];
    suf2_status_t reported;
    start_session();
    encrypted_block(first, 0, 2);
    encrypted_block(second, 1, 2);
    put32(second + 12, BASE + 17);
    expect_derivation();
    expect_decryption(first, 0, SUF2_OK);
    TEST_ASSERT_EQUAL(BOOT_SECTOR_STAGED, boot_session_write(&session, first, &reported));
    /* A second block expects no HKDF call; CMock fails the test if one is made. */
    suf2_gcm_start_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_gcm_update_ExpectAnyArgsAndReturn(SUF2_E_CRYPTO_BACKEND);
    suf2_gcm_finish_ExpectAnyArgsAndReturn(SUF2_OK);
    TEST_ASSERT_EQUAL(BOOT_SECTOR_REJECTED, boot_session_write(&session, second, &reported));
}

void test_a_different_salt_is_rejected_without_deriving_a_second_key(void)
{
    uint8_t first[SUF2_BLOCK_SIZE], second[SUF2_BLOCK_SIZE];
    suf2_status_t reported;
    start_session();
    encrypted_block(first, 0, 2);
    expect_derivation();
    expect_decryption(first, 0, SUF2_OK);
    TEST_ASSERT_EQUAL(BOOT_SECTOR_STAGED, boot_session_write(&session, first, &reported));
    encrypted_block(second, 1, 2);
    second[44] ^= 1;
    TEST_ASSERT_EQUAL(BOOT_SECTOR_REJECTED, boot_session_write(&session, second, &reported));
    TEST_ASSERT_EQUAL(SUF2_E_PACKAGE_MISMATCH, reported);
}

void test_a_failed_derivation_is_never_retried(void)
{
    uint8_t block[SUF2_BLOCK_SIZE];
    suf2_status_t reported;
    start_session();
    encrypted_block(block, 0, 2);
    suf2_get_encryption_key_ExpectAnyArgsAndReturn(SUF2_KEY_BACKEND_FAILED);
    TEST_ASSERT_EQUAL(BOOT_SECTOR_REJECTED, boot_session_write(&session, block, &reported));
    TEST_ASSERT_EQUAL(SUF2_E_CRYPTO_BACKEND, reported);
    TEST_ASSERT_EQUAL(BOOT_STATE_FAILED, session.state);
    TEST_ASSERT_EQUAL_UINT32(0, staged_writes);
}

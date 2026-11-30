// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

#include <string.h>
#include "unity.h"
#include "suf2/suf2.h"
#include "mock_suf2_crypto_port.h"
#include "mock_suf2_key_port.h"
#include "suf2_format.h"

TEST_SOURCE_FILE("suf2_manifest.c")
TEST_SOURCE_FILE("suf2_session.c")
TEST_SOURCE_FILE("suf2_region.c")

#define FAMILY 0x12345678u
#define BASE 0x10020000u

static uint8_t storage[201];
static uint8_t *manifest;
static uint8_t packet[SUF2_BLOCK_SIZE];
static uint8_t plaintext[SUF2_BLOCK_PLAINTEXT_MAX];
static suf2_block_metadata_t metadata;
static suf2_package_crypto_session_t session;
static const suf2_block_policy_t block_policy = {
    .family_id = FAMILY, .max_blocks = 8, .max_manifest_size = SUF2_MAX_MANIFEST_SIZE,
    .image_capacity = SUF2_BLOCK_PLAINTEXT_MAX, .manifest_capacity = SUF2_BLOCK_PLAINTEXT_MAX,
};
static suf2_manifest_policy_t manifest_policy;
static const char *creator;
static const uint8_t *timestamp;
static const suf2_manifest_region_view_t *regions;
static uint32_t count;
static const uint8_t key[SUF2_AES_KEY_SIZE] = {[0] = 0x42, [31] = 0x24};

static void put32(uint8_t *p, uint32_t value)
{
    for (unsigned i = 0; i < 4; i++) p[i] = (uint8_t)(value >> (8 * i));
}

void setUp(void)
{
    memset(storage, 0, sizeof storage);
    manifest = storage + 1; /* Borrowed views must work without native alignment. */
    memcpy(manifest, "SUF2", 4);
    memcpy(manifest + 4, "unit test", 9);
    memcpy(manifest + 32, "fixture-builder", 15);
    put32(manifest + 16, 1);
    put32(manifest + 20, 2);
    put32(manifest + 24, 0x89abcdefu);
    put32(manifest + 28, 0x01234567u);
    put32(manifest + 48, 7);
    put32(manifest + 52, FAMILY);
    put32(manifest + 56, BASE);
    put32(manifest + 60, 100);
    put32(manifest + 96, BASE + 0x2000);
    put32(manifest + 100, 50);
    manifest[200 - SUF2_SIGNATURE_SIZE + 31] = 1;
    manifest[199] = 1;
    manifest_policy = (suf2_manifest_policy_t){.family_id = FAMILY, .max_regions = 2};
    creator = "unchanged";
    timestamp = storage;
    regions = NULL;
    count = 99;
    memset(plaintext, 0xa5, sizeof plaintext);
    memset(&metadata, 0xa5, sizeof metadata);
    suf2_package_crypto_session_clear(&session);
    memset(packet, 0, sizeof packet);
    put32(packet, SUF2_MAGIC_START0);
    put32(packet + 4, SUF2_MAGIC_START1);
    put32(packet + 8, SUF2_BLOCK_FLAGS);
    put32(packet + 12, BASE);
    put32(packet + 16, 64);
    put32(packet + 20, 1);
    put32(packet + 24, 2);
    put32(packet + 28, FAMILY);
    put32(packet + 32, 17);
    put32(packet + 36, SUF2_TRANSPORT_IMAGE);
    memset(packet + SUF2_CONTENT_OFFSET, 0x33, 17);
    put32(packet + 508, SUF2_MAGIC_END);
}

void tearDown(void) {}

static void expect_signature(suf2_status_t result)
{
    suf2_get_public_key_ExpectAnyArgsAndReturn(SUF2_KEY_OK);
    suf2_sha256_start_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_update_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_update_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_finish_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_p256_verify_ExpectAnyArgsAndReturn(result);
}

static suf2_manifest_result_t verify(uint32_t length)
{
    return suf2_manifest_verify(manifest, length, &manifest_policy,
                                &creator, &timestamp, &regions, &count);
}

static void assert_manifest_outputs_unchanged(void)
{
    TEST_ASSERT_EQUAL_STRING("unchanged", creator);
    TEST_ASSERT_EQUAL_PTR(storage, timestamp);
    TEST_ASSERT_NULL(regions);
    TEST_ASSERT_EQUAL_UINT32(99, count);
}

void test_manifest_returns_exact_borrowed_views_with_optional_policy(void)
{
    uint32_t minimum = 7;
    manifest_policy.product_name = manifest + 4;
    manifest_policy.min_security_version = &minimum;
    expect_signature(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_OK, verify(200));
    TEST_ASSERT_EQUAL_PTR(manifest + 32, creator);
    TEST_ASSERT_EQUAL_STRING("fixture-builder", creator);
    TEST_ASSERT_EQUAL_PTR(manifest + 24, timestamp);
    TEST_ASSERT_EQUAL_PTR(manifest + 56, regions);
    TEST_ASSERT_EQUAL_PTR(manifest + 96, regions[1]);
    TEST_ASSERT_EQUAL_UINT32(2, count);
    TEST_ASSERT_EQUAL_HEX8(0xef, timestamp[0]);
    TEST_ASSERT_EQUAL_HEX8(0x01, timestamp[7]);
    memset(manifest + 32, 0, SUF2_CREATOR_NAME_SIZE);
    memset(manifest + 24, 0, 8);
    manifest_policy.product_name = NULL;
    manifest_policy.min_security_version = NULL;
    expect_signature(SUF2_OK); /* Omitted optional checks never omit authentication. */
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_OK, verify(200));
    TEST_ASSERT_EQUAL_STRING("", creator);
}

void test_manifest_failure_never_publishes_views(void)
{
    expect_signature(SUF2_E_SIGNATURE);
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_SIGNATURE, verify(200));
    assert_manifest_outputs_unchanged();
    manifest[200 - 32] = 0x80; /* Above the permitted low-S range. */
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_SIGNATURE, verify(200));
    assert_manifest_outputs_unchanged();
}

void test_manifest_policy_rejects_family_version_and_invalid_configuration(void)
{
    manifest_policy.family_id++;
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_WRONG_FAMILY, verify(200));
    manifest_policy.family_id = FAMILY;
    uint32_t minimum = 8;
    manifest_policy.min_security_version = &minimum;
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_VERSION_TOO_OLD, verify(200));
    manifest_policy.max_regions = 0;
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_ARGUMENT, verify(200));
    assert_manifest_outputs_unchanged();
}

void test_manifest_requires_exact_length_and_bounded_regions(void)
{
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_FORMAT, verify(199));
    put32(manifest + 20, 1);
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_FORMAT, verify(200));
    put32(manifest + 20, 0);
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_FORMAT, verify(200));
    put32(manifest + 20, SUF2_MAX_REGIONS + 1);
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_TOO_LARGE, verify(200));
    assert_manifest_outputs_unchanged();
}

void test_manifest_rejects_adjacent_overlapping_empty_and_wrapping_regions(void)
{
    const uint32_t starts[] = {BASE + 100, BASE + 50, BASE - 0x1000, BASE + 0x2000, 0xfffffff0u};
    const uint32_t lengths[] = {50, 50, 50, 0, 0x20};
    for (unsigned i = 0; i < 5; i++) {
        put32(manifest + 96, starts[i]);
        put32(manifest + 100, lengths[i]);
        TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_FORMAT, verify(200));
    }
    put32(manifest + 100, 0x10);
    expect_signature(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_OK, verify(200));
}

void test_manifest_validates_name_encodings(void)
{
    manifest[8] = 0;
    manifest[9] = 'x';
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_FORMAT, verify(200));
    setUp();
    manifest[5] = 0x1f;
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_FORMAT, verify(200));
    setUp();
    memset(manifest + 32, 'c', SUF2_CREATOR_NAME_SIZE);
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_FORMAT, verify(200));
    setUp();
    manifest[0] = 'X';
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_FORMAT, verify(200));
}

void test_plaintext_processing_returns_metadata_without_key_lookup(void)
{
    TEST_ASSERT_EQUAL(SUF2_SESSION_PROCESS_READY,
                      suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
    TEST_ASSERT_EQUAL(SUF2_BLOCK_KIND_IMAGE, metadata.kind);
    TEST_ASSERT_EQUAL_UINT32(BASE, metadata.location.image_address);
    TEST_ASSERT_EQUAL_UINT32(17, metadata.plaintext_length);
    TEST_ASSERT_EQUAL_UINT32(1, metadata.block_no);
    TEST_ASSERT_EQUAL_UINT32(2, metadata.num_blocks);
    TEST_ASSERT_FALSE(metadata.encrypted);
    TEST_ASSERT_EQUAL_MEMORY(packet + SUF2_CONTENT_OFFSET, plaintext, 17);
    TEST_ASSERT_EQUAL_HEX8(0xa5, plaintext[17]);
}

static void encrypt_packet(void)
{
    put32(packet + 36, SUF2_TRANSPORT_IMAGE_ENCRYPTED);
    put32(packet + 40, 3);
    memset(packet + 44, 0x11, SUF2_SALT_SIZE);
}

static void expect_key(suf2_key_result_t result)
{
    suf2_get_encryption_key_ExpectAnyArgsAndReturn(result);
    if (result == SUF2_KEY_OK)
        suf2_get_encryption_key_ReturnArrayThruPtr_package_key(key, sizeof key);
}

static void expect_decrypt(suf2_status_t result)
{
    static const uint8_t output[17] = {0x66};
    static uint32_t written = 17, final = 0;
    suf2_gcm_start_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_gcm_update_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_gcm_update_ReturnArrayThruPtr_output(output, sizeof output);
    suf2_gcm_update_ReturnThruPtr_written(&written);
    suf2_gcm_finish_ExpectAnyArgsAndReturn(result);
    suf2_gcm_finish_ReturnThruPtr_written(&final);
}

void test_encrypted_contexts_derive_independently_and_bind_zero_salt(void)
{
    suf2_package_crypto_session_t other = SUF2_PACKAGE_CRYPTO_SESSION_INITIALIZER;
    encrypt_packet();
    memset(packet + 44, 0, SUF2_SALT_SIZE);
    expect_key(SUF2_KEY_OK);
    expect_decrypt(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_SESSION_PROCESS_READY,
                      suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
    expect_key(SUF2_KEY_OK);
    expect_decrypt(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_SESSION_PROCESS_READY,
                      suf2_session_process(&other, &block_policy, packet, plaintext, &metadata));
    expect_decrypt(SUF2_OK); /* No second derivation for the original context. */
    TEST_ASSERT_EQUAL(SUF2_SESSION_PROCESS_READY,
                      suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
    packet[44] = 1;
    TEST_ASSERT_EQUAL(SUF2_SESSION_PACKAGE_MISMATCH,
                      suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
    packet[44] = 0;
    TEST_ASSERT_EQUAL(SUF2_SESSION_FAILED,
                      suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
    suf2_package_crypto_session_clear(&other);
}

void test_failed_derivation_is_not_retried_until_explicit_reset(void)
{
    encrypt_packet();
    expect_key(SUF2_KEY_BACKEND_FAILED);
    TEST_ASSERT_EQUAL(SUF2_SESSION_BACKEND_FAILED,
                      suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
    TEST_ASSERT_EQUAL(SUF2_SESSION_FAILED,
                      suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
    suf2_package_crypto_session_clear(&session);
    expect_key(SUF2_KEY_OK);
    expect_decrypt(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_SESSION_PROCESS_READY,
                      suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
}

void test_failed_tag_and_ignored_traffic_leave_outputs_unchanged(void)
{
    uint8_t expected[sizeof plaintext];
    suf2_block_metadata_t expected_metadata;
    memcpy(expected, plaintext, sizeof expected);
    memcpy(&expected_metadata, &metadata, sizeof metadata);
    encrypt_packet();
    expect_key(SUF2_KEY_OK);
    expect_decrypt(SUF2_E_GCM_TAG);
    TEST_ASSERT_EQUAL(SUF2_SESSION_INVALID_TAG,
                      suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
    put32(packet + 28, FAMILY + 1);
    TEST_ASSERT_EQUAL(SUF2_SESSION_PROCESS_IGNORED,
                      suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
    TEST_ASSERT_EQUAL_MEMORY(expected, plaintext, sizeof expected);
    TEST_ASSERT_EQUAL_MEMORY(&expected_metadata, &metadata, sizeof metadata);
}

void test_block_limits_are_checked_before_decryption(void)
{
    encrypt_packet();
    suf2_block_policy_t policy = block_policy;
    policy.image_capacity = 16;
    TEST_ASSERT_EQUAL(SUF2_SESSION_OUT_OF_BOUNDS,
                      suf2_session_process(&session, &policy, packet, plaintext, &metadata));
    suf2_package_crypto_session_clear(&session);
    put32(packet + 36, SUF2_TRANSPORT_MANIFEST_ENCRYPTED);
    put32(packet + 12, SUF2_MAX_MANIFEST_SIZE - 16);
    TEST_ASSERT_EQUAL(SUF2_SESSION_OUT_OF_BOUNDS,
                      suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
}

void test_failed_gcm_start_is_not_finalized_and_never_publishes_outputs(void)
{
    uint8_t expected[sizeof plaintext];
    suf2_block_metadata_t expected_metadata = metadata;
    memcpy(expected, plaintext, sizeof expected);
    encrypt_packet();
    expect_key(SUF2_KEY_OK);
    suf2_gcm_start_ExpectAnyArgsAndReturn(SUF2_E_CRYPTO_BACKEND);
    TEST_ASSERT_EQUAL(SUF2_SESSION_BACKEND_FAILED,
                      suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
    TEST_ASSERT_EQUAL_MEMORY(expected, plaintext, sizeof expected);
    TEST_ASSERT_EQUAL_MEMORY(&expected_metadata, &metadata, sizeof metadata);
    TEST_ASSERT_EQUAL(SUF2_SESSION_FAILED,
                      suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
}

void test_gcm_rejects_inconsistent_provider_lengths_without_publishing_outputs(void)
{
    static const uint32_t counts[][2] = {{18, 0}, {17, 1}, {0, 18}, {1, 0}};
    uint8_t expected[sizeof plaintext];
    suf2_block_metadata_t expected_metadata = metadata;
    memcpy(expected, plaintext, sizeof expected);
    encrypt_packet();
    for (unsigned i = 0; i < sizeof counts / sizeof counts[0]; i++) {
        suf2_package_crypto_session_clear(&session);
        expect_key(SUF2_KEY_OK);
        suf2_gcm_start_ExpectAnyArgsAndReturn(SUF2_OK);
        suf2_gcm_update_ExpectAnyArgsAndReturn(SUF2_OK);
        suf2_gcm_update_ReturnThruPtr_written(&counts[i][0]);
        suf2_gcm_finish_ExpectAnyArgsAndReturn(SUF2_OK);
        suf2_gcm_finish_ReturnThruPtr_written(&counts[i][1]);
        TEST_ASSERT_EQUAL(SUF2_SESSION_BACKEND_FAILED,
                          suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
        TEST_ASSERT_EQUAL_MEMORY(expected, plaintext, sizeof expected);
        TEST_ASSERT_EQUAL_MEMORY(&expected_metadata, &metadata, sizeof metadata);
    }
}

void test_failed_gcm_update_is_finalized_once_and_preserves_the_first_error(void)
{
    uint8_t expected[sizeof plaintext];
    memcpy(expected, plaintext, sizeof expected);
    encrypt_packet();
    expect_key(SUF2_KEY_OK);
    suf2_gcm_start_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_gcm_update_ExpectAnyArgsAndReturn(SUF2_E_CRYPTO_BACKEND);
    suf2_gcm_finish_ExpectAnyArgsAndReturn(SUF2_E_GCM_TAG);
    TEST_ASSERT_EQUAL(SUF2_SESSION_BACKEND_FAILED,
                      suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
    TEST_ASSERT_EQUAL_MEMORY(expected, plaintext, sizeof expected);
    TEST_ASSERT_EQUAL(SUF2_SESSION_FAILED,
                      suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
}

void test_region_hash_accumulates_only_plaintext_and_publishes_exact_digest(void)
{
    suf2_region_t region = SUF2_REGION_INITIALIZER;
    const uint8_t bytes[] = {'a', 'b', 'c'};
    const uint8_t expected[SUF2_DIGEST_SIZE] = {[0] = 0x42, [31] = 0x24};
    uint8_t digest[SUF2_DIGEST_SIZE];
    suf2_sha256_start_ExpectAnyArgsAndReturn(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_init(&region, sizeof bytes));
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_update(&region, NULL, 0));
    suf2_sha256_update_ExpectAndReturn(NULL, bytes, 1, SUF2_OK);
    suf2_sha256_update_IgnoreArg_ctx();
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_update(&region, bytes, 1));
    suf2_sha256_update_ExpectAndReturn(NULL, bytes + 1, 2, SUF2_OK);
    suf2_sha256_update_IgnoreArg_ctx();
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_update(&region, bytes + 1, 2));
    suf2_sha256_finish_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_finish_ReturnArrayThruPtr_digest(expected, sizeof expected);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_finish(&region, digest));
    TEST_ASSERT_EQUAL_MEMORY(expected, digest, sizeof digest);
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, suf2_region_finish(&region, digest));
}

void test_region_hash_rejects_short_and_excess_input_without_publishing_digest(void)
{
    suf2_region_t region = SUF2_REGION_INITIALIZER;
    const uint8_t bytes[] = {1, 2};
    uint8_t digest[SUF2_DIGEST_SIZE], expected[SUF2_DIGEST_SIZE];
    memset(digest, 0xa5, sizeof digest);
    memcpy(expected, digest, sizeof expected);
    suf2_sha256_start_ExpectAnyArgsAndReturn(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_init(&region, 1));
    suf2_sha256_finish_ExpectAnyArgsAndReturn(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_E_COVERAGE, suf2_region_finish(&region, digest));
    TEST_ASSERT_EQUAL_MEMORY(expected, digest, sizeof digest);
    suf2_sha256_start_ExpectAnyArgsAndReturn(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_init(&region, 1));
    suf2_sha256_finish_ExpectAnyArgsAndReturn(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_E_COVERAGE, suf2_region_update(&region, bytes, sizeof bytes));
    TEST_ASSERT_EQUAL(SUF2_E_COVERAGE, suf2_region_finish(&region, digest));
    TEST_ASSERT_EQUAL_MEMORY(expected, digest, sizeof digest);
}

void test_region_hash_failed_start_and_update_retain_errors_and_release_resources(void)
{
    suf2_region_t region = SUF2_REGION_INITIALIZER;
    const uint8_t byte = 1;
    uint8_t digest[SUF2_DIGEST_SIZE], expected[SUF2_DIGEST_SIZE];
    memset(digest, 0xa5, sizeof digest);
    memcpy(expected, digest, sizeof expected);
    suf2_sha256_start_ExpectAnyArgsAndReturn(SUF2_E_CRYPTO_BACKEND);
    TEST_ASSERT_EQUAL(SUF2_E_CRYPTO_BACKEND, suf2_region_init(&region, 1));
    TEST_ASSERT_EQUAL(SUF2_E_CRYPTO_BACKEND, suf2_region_finish(&region, digest));
    suf2_sha256_start_ExpectAnyArgsAndReturn(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_init(&region, 1));
    suf2_sha256_update_ExpectAnyArgsAndReturn(SUF2_E_CRYPTO_BACKEND);
    suf2_sha256_finish_ExpectAnyArgsAndReturn(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_E_CRYPTO_BACKEND, suf2_region_update(&region, &byte, 1));
    TEST_ASSERT_EQUAL(SUF2_E_CRYPTO_BACKEND, suf2_region_finish(&region, digest));
    TEST_ASSERT_EQUAL_MEMORY(expected, digest, sizeof digest);
}

void test_region_hash_failed_finalization_does_not_publish_provider_output(void)
{
    suf2_region_t region = SUF2_REGION_INITIALIZER;
    const uint8_t byte = 1;
    const uint8_t provider_output[SUF2_DIGEST_SIZE] = {[0] = 0x42};
    uint8_t digest[SUF2_DIGEST_SIZE], expected[SUF2_DIGEST_SIZE];
    memset(digest, 0xa5, sizeof digest);
    memcpy(expected, digest, sizeof expected);
    suf2_sha256_start_ExpectAnyArgsAndReturn(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_init(&region, 1));
    suf2_sha256_update_ExpectAnyArgsAndReturn(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_update(&region, &byte, 1));
    suf2_sha256_finish_ExpectAnyArgsAndReturn(SUF2_E_CRYPTO_BACKEND);
    suf2_sha256_finish_ReturnArrayThruPtr_digest(provider_output, sizeof provider_output);
    TEST_ASSERT_EQUAL(SUF2_E_CRYPTO_BACKEND, suf2_region_finish(&region, digest));
    TEST_ASSERT_EQUAL_MEMORY(expected, digest, sizeof digest);
}

void test_region_hash_can_cancel_and_reinitialize_but_not_overwrite_active_context(void)
{
    suf2_region_t region = SUF2_REGION_INITIALIZER;
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, suf2_region_init(&region, 0));
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, suf2_region_update(&region, NULL, 0));
    suf2_sha256_start_ExpectAnyArgsAndReturn(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_init(&region, UINT32_MAX));
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, suf2_region_init(&region, 1));
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, suf2_region_update(&region, NULL, 1));
    suf2_sha256_finish_ExpectAnyArgsAndReturn(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_finish(&region, NULL));
    suf2_sha256_start_ExpectAnyArgsAndReturn(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_init(&region, 1));
    suf2_sha256_finish_ExpectAnyArgsAndReturn(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_finish(&region, NULL));
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

#include <string.h>
#include "unity.h"
#include "suf2/suf2_session.h"
#include "mock_suf2_crypto_port.h"
#include "mock_suf2_key_port.h"
#include "suf2_format.h"

TEST_SOURCE_FILE("suf2_session.c")

#define FAMILY 0x12345678u
#define BASE 0x10020000u

static uint8_t packet[SUF2_BLOCK_SIZE];
static uint8_t plaintext[SUF2_BLOCK_PLAINTEXT_MAX];
static suf2_block_metadata_t metadata;
static suf2_package_crypto_session_t session;
static const suf2_block_policy_t block_policy = {
    .family_id = FAMILY, .max_blocks = 8, .max_manifest_size = SUF2_MAX_MANIFEST_SIZE,
    .image_capacity = SUF2_BLOCK_PLAINTEXT_MAX, .manifest_capacity = SUF2_BLOCK_PLAINTEXT_MAX,
};
static const uint8_t key[SUF2_AES_KEY_SIZE] = {[0] = 0x42, [31] = 0x24};

static void put32(uint8_t *p, uint32_t value)
{
    for (unsigned i = 0; i < 4; i++) p[i] = (uint8_t)(value >> (8 * i));
}

void setUp(void)
{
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

void test_session_invalid_arguments_and_policy_do_not_discard_the_bound_key(void)
{
    encrypt_packet();
    expect_key(SUF2_KEY_OK);
    expect_decrypt(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_SESSION_PROCESS_READY,
                      suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
    const suf2_package_crypto_session_t saved = session;
    TEST_ASSERT_EQUAL(SUF2_SESSION_INVALID_ARGUMENT,
                      suf2_session_process(NULL, &block_policy, packet, plaintext, &metadata));
    TEST_ASSERT_EQUAL(SUF2_SESSION_INVALID_ARGUMENT,
                      suf2_session_process(&session, NULL, packet, plaintext, &metadata));
    TEST_ASSERT_EQUAL(SUF2_SESSION_INVALID_ARGUMENT,
                      suf2_session_process(&session, &block_policy, NULL, plaintext, &metadata));
    TEST_ASSERT_EQUAL(SUF2_SESSION_INVALID_ARGUMENT,
                      suf2_session_process(&session, &block_policy, packet, NULL, &metadata));
    TEST_ASSERT_EQUAL(SUF2_SESSION_INVALID_ARGUMENT,
                      suf2_session_process(&session, &block_policy, packet, plaintext, NULL));
    for (unsigned i = 0; i < 7; i++) {
        suf2_block_policy_t invalid = block_policy;
        switch (i) {
        case 0: invalid.max_blocks = 1; break;
        case 1: invalid.max_manifest_size = 159; break;
        case 2: invalid.max_manifest_size = SUF2_MAX_MANIFEST_SIZE + 1; break;
        case 3: invalid.image_capacity = 0; break;
        case 4: invalid.image_capacity = SUF2_BLOCK_PLAINTEXT_MAX + 1; break;
        case 5: invalid.manifest_capacity = 0; break;
        case 6: invalid.manifest_capacity = SUF2_BLOCK_PLAINTEXT_MAX + 1; break;
        }
        TEST_ASSERT_EQUAL(SUF2_SESSION_INVALID_ARGUMENT,
                          suf2_session_process(&session, &invalid, packet, plaintext, &metadata));
        TEST_ASSERT_EQUAL_MEMORY(&saved, &session, sizeof session);
    }
    expect_decrypt(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_SESSION_PROCESS_READY,
                      suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
}

void test_session_foreign_blocks_preserve_outputs_and_active_binding(void)
{
    encrypt_packet();
    expect_key(SUF2_KEY_OK);
    expect_decrypt(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_SESSION_PROCESS_READY,
                      suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
    uint8_t original[sizeof packet], expected[sizeof plaintext];
    memcpy(original, packet, sizeof original);
    memcpy(expected, plaintext, sizeof expected);
    const suf2_block_metadata_t expected_metadata = metadata;
    const suf2_package_crypto_session_t saved = session;
    const unsigned offsets[] = {0, 4, 508, 8, 28};
    for (unsigned i = 0; i < sizeof offsets / sizeof offsets[0]; i++) {
        memcpy(packet, original, sizeof packet);
        put32(packet + offsets[i], 0);
        TEST_ASSERT_EQUAL(SUF2_SESSION_PROCESS_IGNORED,
                          suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
        TEST_ASSERT_EQUAL_MEMORY(expected, plaintext, sizeof expected);
        TEST_ASSERT_EQUAL_MEMORY(&expected_metadata, &metadata, sizeof metadata);
        TEST_ASSERT_EQUAL_MEMORY(&saved, &session, sizeof session);
    }
    memcpy(packet, original, sizeof packet);
    expect_decrypt(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_SESSION_PROCESS_READY,
                      suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
}

void test_session_matching_malformed_blocks_latch_failure_without_publishing_outputs(void)
{
    static const struct {
        unsigned offset;
        uint32_t value;
        suf2_session_result_t result;
        const char *reason;
    } cases[] = {
        {8, SUF2_BLOCK_FLAGS | 2u, SUF2_SESSION_INVALID_FORMAT, "unexpected UF2 flag"},
        {16, 61, SUF2_SESSION_INVALID_FORMAT, "unrounded payload size"},
        {32, 0, SUF2_SESSION_INVALID_FORMAT, "empty content"},
        {32, SUF2_BLOCK_PLAINTEXT_MAX + 1, SUF2_SESSION_INVALID_FORMAT, "oversized content"},
        {36, 7, SUF2_SESSION_INVALID_FORMAT, "old transport kind"},
        {40, 1, SUF2_SESSION_INVALID_FORMAT, "plaintext key ID"},
        {44, 1, SUF2_SESSION_INVALID_FORMAT, "plaintext salt"},
        {60, 1, SUF2_SESSION_INVALID_FORMAT, "plaintext tag"},
        {93, 1, SUF2_SESSION_INVALID_PADDING, "nonzero padding"},
        {36, SUF2_TRANSPORT_IMAGE_ENCRYPTED, SUF2_SESSION_INVALID_FORMAT, "zero encrypted key ID"},
        {24, 1, SUF2_SESSION_OUT_OF_BOUNDS, "too few blocks"},
        {24, 9, SUF2_SESSION_OUT_OF_BOUNDS, "too many blocks"},
        {20, 2, SUF2_SESSION_OUT_OF_BOUNDS, "index outside declared count"},
        {12, 0xfffffff0u, SUF2_SESSION_OUT_OF_BOUNDS, "wrapping image address"},
    };
    uint8_t original[sizeof packet], expected[sizeof plaintext];
    memcpy(original, packet, sizeof original);
    memcpy(expected, plaintext, sizeof expected);
    const suf2_block_metadata_t expected_metadata = metadata;
    for (unsigned i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        suf2_package_crypto_session_clear(&session);
        memcpy(packet, original, sizeof packet);
        put32(packet + cases[i].offset, cases[i].value);
        TEST_ASSERT_EQUAL_MESSAGE(cases[i].result,
                                 suf2_session_process(&session, &block_policy, packet, plaintext, &metadata),
                                 cases[i].reason);
        TEST_ASSERT_EQUAL_MEMORY(expected, plaintext, sizeof expected);
        TEST_ASSERT_EQUAL_MEMORY(&expected_metadata, &metadata, sizeof metadata);
        memcpy(packet, original, sizeof packet);
        TEST_ASSERT_EQUAL(SUF2_SESSION_FAILED,
                          suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
    }
    suf2_package_crypto_session_clear(&session);
    TEST_ASSERT_EQUAL(SUF2_SESSION_PROCESS_READY,
                      suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
}

void test_session_authenticates_exact_aad_and_global_nonce_before_publishing_gcm_tail(void)
{
    encrypt_packet();
    put32(packet + 12, 12);
    put32(packet + 20, 3);
    put32(packet + 24, 4);
    put32(packet + 36, SUF2_TRANSPORT_MANIFEST_ENCRYPTED);
    uint8_t aad[68] = "SUF2-PACKAGE-BLOCK-AEAD";
    const uint8_t nonce[12] = {3};
    put32(aad + 24, FAMILY);
    put32(aad + 28, SUF2_TRANSPORT_MANIFEST_ENCRYPTED);
    put32(aad + 32, 3);
    put32(aad + 36, 4);
    put32(aad + 40, 3);
    put32(aad + 44, 12);
    put32(aad + 48, 17);
    memset(aad + 52, 0x11, SUF2_SALT_SIZE);
    const uint8_t head[] = {0x66};
    const uint8_t tail[16] = {[0] = 0x77, [15] = 0x88};
    uint32_t written = sizeof head, final = sizeof tail;
    expect_key(SUF2_KEY_OK);
    suf2_gcm_start_ExpectWithArrayAndReturn(NULL, 0, key, sizeof key, nonce, sizeof nonce,
                                           aad, sizeof aad, sizeof aad, SUF2_OK);
    suf2_gcm_start_IgnoreArg_ctx();
    suf2_gcm_update_ExpectWithArrayAndReturn(NULL, 0, packet + SUF2_CONTENT_OFFSET, 17, 17,
                                            NULL, 0, SUF2_BLOCK_PLAINTEXT_MAX + 16, NULL, 0, SUF2_OK);
    suf2_gcm_update_IgnoreArg_ctx();
    suf2_gcm_update_IgnoreArg_output();
    suf2_gcm_update_IgnoreArg_written();
    suf2_gcm_update_ReturnArrayThruPtr_output(head, sizeof head);
    suf2_gcm_update_ReturnThruPtr_written(&written);
    suf2_gcm_finish_ExpectWithArrayAndReturn(NULL, 0, packet + 60, SUF2_TAG_SIZE,
                                            NULL, 0, NULL, 0, SUF2_OK);
    suf2_gcm_finish_IgnoreArg_ctx();
    suf2_gcm_finish_IgnoreArg_output();
    suf2_gcm_finish_IgnoreArg_written();
    suf2_gcm_finish_ReturnArrayThruPtr_output(tail, sizeof tail);
    suf2_gcm_finish_ReturnThruPtr_written(&final);
    TEST_ASSERT_EQUAL(SUF2_SESSION_PROCESS_READY,
                      suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
    TEST_ASSERT_EQUAL_HEX8(head[0], plaintext[0]);
    TEST_ASSERT_EQUAL_MEMORY(tail, plaintext + 1, sizeof tail);
    TEST_ASSERT_EQUAL_HEX8(0xa5, plaintext[17]);
    TEST_ASSERT_TRUE(metadata.encrypted);
    TEST_ASSERT_EQUAL(SUF2_BLOCK_KIND_MANIFEST, metadata.kind);
    TEST_ASSERT_EQUAL_UINT32(12, metadata.location.manifest_offset);
    TEST_ASSERT_EQUAL_UINT32(3, metadata.block_no);
    TEST_ASSERT_EQUAL_UINT32(4, metadata.num_blocks);
}

void test_session_firmware_required_policy_allows_plaintext_manifest_but_not_image(void)
{
    suf2_block_policy_t policy = block_policy;
    policy.require_encryption = true;
    put32(packet + 36, SUF2_TRANSPORT_MANIFEST);
    put32(packet + 12, 0);
    TEST_ASSERT_EQUAL(SUF2_SESSION_PROCESS_READY,
                      suf2_session_process(&session, &policy, packet, plaintext, &metadata));
    TEST_ASSERT_EQUAL(SUF2_BLOCK_KIND_MANIFEST, metadata.kind);
    TEST_ASSERT_EQUAL_UINT32(0, metadata.location.manifest_offset);
    TEST_ASSERT_FALSE(metadata.encrypted);
    const suf2_block_metadata_t saved = metadata;
    put32(packet + 36, SUF2_TRANSPORT_IMAGE);
    put32(packet + 12, BASE);
    TEST_ASSERT_EQUAL(SUF2_SESSION_ENCRYPTION_REQUIRED,
                      suf2_session_process(&session, &policy, packet, plaintext, &metadata));
    TEST_ASSERT_EQUAL_MEMORY(&saved, &metadata, sizeof metadata);
}

void test_session_unavailable_encryption_keys_fail_once_until_reset(void)
{
    const suf2_key_result_t failures[] = {SUF2_KEY_NOT_FOUND, SUF2_KEY_INVALID, SUF2_KEY_INVALID_ARGUMENT};
    encrypt_packet();
    for (unsigned i = 0; i < sizeof failures / sizeof failures[0]; i++) {
        suf2_package_crypto_session_clear(&session);
        expect_key(failures[i]);
        TEST_ASSERT_EQUAL(SUF2_SESSION_KEY_UNAVAILABLE,
                          suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
        TEST_ASSERT_EQUAL(SUF2_SESSION_FAILED,
                          suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
        for (unsigned j = 0; j < sizeof plaintext; j++) TEST_ASSERT_EQUAL_HEX8(0xa5, plaintext[j]);
    }
    suf2_package_crypto_session_clear(&session);
    expect_key(SUF2_KEY_OK);
    expect_decrypt(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_SESSION_PROCESS_READY,
                      suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
}

void test_session_count_and_encrypted_key_id_cannot_change_after_binding(void)
{
    const unsigned offsets[] = {24, 40};
    const uint32_t changes[] = {3, 4};
    for (unsigned i = 0; i < sizeof offsets / sizeof offsets[0]; i++) {
        setUp();
        encrypt_packet();
        expect_key(SUF2_KEY_OK);
        expect_decrypt(SUF2_OK);
        TEST_ASSERT_EQUAL(SUF2_SESSION_PROCESS_READY,
                          suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
        uint8_t expected[sizeof plaintext];
        memcpy(expected, plaintext, sizeof expected);
        const suf2_block_metadata_t saved = metadata;
        put32(packet + offsets[i], changes[i]);
        TEST_ASSERT_EQUAL(SUF2_SESSION_PACKAGE_MISMATCH,
                          suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
        TEST_ASSERT_EQUAL_MEMORY(expected, plaintext, sizeof expected);
        TEST_ASSERT_EQUAL_MEMORY(&saved, &metadata, sizeof metadata);
        TEST_ASSERT_EQUAL(SUF2_SESSION_FAILED,
                          suf2_session_process(&session, &block_policy, packet, plaintext, &metadata));
    }
}


// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

#include <string.h>
#include "unity.h"
#include "key_lookup.h"
#include "mock_suf2_crypto_port.h"

TEST_SOURCE_FILE("key_lookup.c")

static suf2_key_result_t validation;
static boot_signing_key_t signing = {.id = 1, .public_key = {[0] = 4}};
static const boot_master_key_t master = {.id = 3, .key = {[0] = 0x42}};
static const boot_test_keys_t policy = {
    .keys = &signing, .key_count = 1, .master_keys = &master, .master_key_count = 1,
};

suf2_key_result_t boot_validate_public_key(const uint8_t *key)
{
    TEST_ASSERT_EQUAL_PTR(signing.public_key, key);
    return validation;
}

void setUp(void) { validation = SUF2_KEY_OK; }
void tearDown(void) {}

void test_policy_rejects_duplicate_or_zero_key_identifiers(void)
{
    const boot_signing_key_t signing[] = {{.id = 1}, {.id = 1}};
    const boot_master_key_t masters[] = {{.id = 2}, {.id = 2}};
    boot_test_keys_t keys = {.keys = signing, .key_count = 2};
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, boot_key_config_check(&keys));

    keys.keys = NULL;
    keys.key_count = 0;
    keys.master_keys = masters;
    keys.master_key_count = 2;
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, boot_key_config_check(&keys));

    const boot_signing_key_t zero_id = {.id = 0};
    keys.keys = &zero_id;
    keys.key_count = 1;
    keys.master_keys = NULL;
    keys.master_key_count = 0;
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, boot_key_config_check(&keys));
}

void test_public_lookup_returns_only_authorized_valid_keys_and_preserves_failures(void)
{
    uint8_t output[SUF2_PUBLIC_KEY_SIZE], expected[sizeof output];
    memset(output, 0xa5, sizeof output);
    memcpy(expected, output, sizeof expected);
    TEST_ASSERT_EQUAL(SUF2_KEY_NOT_FOUND, boot_key_public(&policy, 2, output));
    TEST_ASSERT_EQUAL_MEMORY(expected, output, sizeof output);
    validation = SUF2_KEY_INVALID;
    TEST_ASSERT_EQUAL(SUF2_KEY_INVALID, boot_key_public(&policy, 1, output));
    TEST_ASSERT_EQUAL_MEMORY(expected, output, sizeof output);
    validation = SUF2_KEY_OK;
    TEST_ASSERT_EQUAL(SUF2_KEY_OK, boot_key_public(&policy, 1, output));
    TEST_ASSERT_EQUAL_MEMORY(signing.public_key, output, sizeof output);
}

void test_encryption_lookup_uses_spec_derivation_and_never_publishes_failed_output(void)
{
    static const uint8_t salt[SUF2_SALT_SIZE] = {1};
    static const uint8_t info[] = "SUF2-PACKAGE-AEAD-v1";
    static const uint8_t derived[SUF2_AES_KEY_SIZE] = {[0] = 0xd0, [31] = 0xd1};
    uint8_t output[SUF2_AES_KEY_SIZE], expected[sizeof output];
    memset(output, 0xa5, sizeof output);
    memcpy(expected, output, sizeof expected);
    TEST_ASSERT_EQUAL(SUF2_KEY_NOT_FOUND, boot_key_encryption(&policy, 2, salt, output));
    suf2_hkdf_sha256_ExpectAnyArgsAndReturn(SUF2_E_CRYPTO_BACKEND);
    suf2_hkdf_sha256_ReturnArrayThruPtr_out(derived, sizeof derived);
    TEST_ASSERT_EQUAL(SUF2_KEY_BACKEND_FAILED, boot_key_encryption(&policy, 3, salt, output));
    TEST_ASSERT_EQUAL_MEMORY(expected, output, sizeof output);
    suf2_hkdf_sha256_ExpectWithArrayAndReturn(salt, sizeof salt, master.key, sizeof master.key,
                                             info, sizeof info - 1, sizeof info - 1, NULL, 0, SUF2_OK);
    suf2_hkdf_sha256_IgnoreArg_out();
    suf2_hkdf_sha256_ReturnArrayThruPtr_out(derived, sizeof derived);
    TEST_ASSERT_EQUAL(SUF2_KEY_OK, boot_key_encryption(&policy, 3, salt, output));
    TEST_ASSERT_EQUAL_MEMORY(derived, output, sizeof output);
}

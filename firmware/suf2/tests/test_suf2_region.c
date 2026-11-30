// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

#include <string.h>
#include "unity.h"
#include "suf2/suf2_region.h"
#include "mock_suf2_crypto_port.h"

TEST_SOURCE_FILE("suf2_region.c")

void setUp(void) {}
void tearDown(void) {}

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

void test_region_invalid_arguments_do_not_consume_an_active_hash(void)
{
    suf2_region_t region = SUF2_REGION_INITIALIZER;
    const uint8_t bytes[] = {1, 2};
    uint8_t digest[SUF2_DIGEST_SIZE];
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, suf2_region_init(NULL, 2));
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, suf2_region_update(NULL, bytes, sizeof bytes));
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, suf2_region_finish(NULL, digest));
    suf2_sha256_start_ExpectAnyArgsAndReturn(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_init(&region, sizeof bytes));
    TEST_ASSERT_EQUAL(SUF2_E_ARGUMENT, suf2_region_update(&region, NULL, 1));
    suf2_sha256_update_ExpectAnyArgsAndReturn(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_update(&region, bytes, sizeof bytes));
    suf2_sha256_finish_ExpectAnyArgsAndReturn(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_finish(&region, digest));
}

void test_region_update_failure_takes_precedence_over_cleanup_failure(void)
{
    suf2_region_t region = SUF2_REGION_INITIALIZER;
    const uint8_t byte = 1;
    uint8_t digest[SUF2_DIGEST_SIZE];
    memset(digest, 0xa5, sizeof digest);
    suf2_sha256_start_ExpectAnyArgsAndReturn(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_init(&region, 1));
    suf2_sha256_update_ExpectAnyArgsAndReturn(SUF2_E_CRYPTO_BACKEND);
    suf2_sha256_finish_ExpectAnyArgsAndReturn(SUF2_E_ARGUMENT);
    TEST_ASSERT_EQUAL(SUF2_E_CRYPTO_BACKEND, suf2_region_update(&region, &byte, 1));
    TEST_ASSERT_EQUAL(SUF2_E_CRYPTO_BACKEND, suf2_region_update(&region, &byte, 1));
    TEST_ASSERT_EQUAL(SUF2_E_CRYPTO_BACKEND, suf2_region_finish(&region, digest));
    for (unsigned i = 0; i < sizeof digest; i++) TEST_ASSERT_EQUAL_HEX8(0xa5, digest[i]);
}

void test_region_contexts_can_accumulate_independently_when_interleaved(void)
{
    suf2_region_t first = SUF2_REGION_INITIALIZER, second = SUF2_REGION_INITIALIZER;
    const uint8_t bytes[] = {1, 2};
    const uint8_t first_hash[SUF2_DIGEST_SIZE] = {[0] = 0x11};
    const uint8_t second_hash[SUF2_DIGEST_SIZE] = {[0] = 0x22};
    uint8_t digest[SUF2_DIGEST_SIZE];
    suf2_sha256_start_ExpectAnyArgsAndReturn(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_init(&first, 1));
    suf2_sha256_start_ExpectAnyArgsAndReturn(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_init(&second, 2));
    suf2_sha256_update_ExpectAndReturn(NULL, bytes, 1, SUF2_OK);
    suf2_sha256_update_IgnoreArg_ctx();
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_update(&second, bytes, 1));
    suf2_sha256_update_ExpectAndReturn(NULL, bytes + 1, 1, SUF2_OK);
    suf2_sha256_update_IgnoreArg_ctx();
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_update(&first, bytes + 1, 1));
    suf2_sha256_finish_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_finish_ReturnArrayThruPtr_digest(first_hash, sizeof first_hash);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_finish(&first, digest));
    TEST_ASSERT_EQUAL_MEMORY(first_hash, digest, sizeof digest);
    suf2_sha256_update_ExpectAndReturn(NULL, bytes + 1, 1, SUF2_OK);
    suf2_sha256_update_IgnoreArg_ctx();
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_update(&second, bytes + 1, 1));
    suf2_sha256_finish_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_finish_ReturnArrayThruPtr_digest(second_hash, sizeof second_hash);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_region_finish(&second, digest));
    TEST_ASSERT_EQUAL_MEMORY(second_hash, digest, sizeof digest);
}

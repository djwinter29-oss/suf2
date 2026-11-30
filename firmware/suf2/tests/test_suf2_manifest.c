// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

#include <string.h>
#include "unity.h"
#include "suf2/suf2_manifest.h"
#include "mock_suf2_crypto_port.h"
#include "mock_suf2_key_port.h"
#include "suf2_format.h"

TEST_SOURCE_FILE("suf2_manifest.c")

#define FAMILY 0x12345678u
#define BASE 0x10020000u

static _Alignas(uint32_t) uint8_t storage[201];
static uint8_t *manifest;
static suf2_manifest_policy_t manifest_policy;
static const char *creator;
static const uint8_t *timestamp;
static const suf2_manifest_region_view_t *regions;
static uint32_t count;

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

void test_manifest_region_accessors_read_unaligned_borrowed_entries_without_copying(void)
{
    for (unsigned i = 0; i < SUF2_DIGEST_SIZE; i++) manifest[104 + i] = (uint8_t)(0x80 + i);
    expect_signature(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_OK, verify(200));
    TEST_ASSERT_EQUAL_HEX32(BASE, suf2_manifest_region_start(regions[0]));
    TEST_ASSERT_EQUAL_UINT32(100, suf2_manifest_region_length(regions[0]));
    TEST_ASSERT_EQUAL_HEX32(BASE + 0x2000, suf2_manifest_region_start(regions[1]));
    TEST_ASSERT_EQUAL_UINT32(50, suf2_manifest_region_length(regions[1]));
    TEST_ASSERT_EQUAL_PTR(manifest + 104, suf2_manifest_region_digest(regions[1]));
    TEST_ASSERT_EQUAL_MEMORY(manifest + 104, suf2_manifest_region_digest(regions[1]), SUF2_DIGEST_SIZE);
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

void test_manifest_requires_all_outputs_and_valid_trusted_policy(void)
{
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_ARGUMENT,
                      suf2_manifest_verify(NULL, 200, &manifest_policy, &creator, &timestamp, &regions, &count));
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_ARGUMENT,
                      suf2_manifest_verify(manifest, 200, NULL, &creator, &timestamp, &regions, &count));
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_ARGUMENT,
                      suf2_manifest_verify(manifest, 200, &manifest_policy, NULL, &timestamp, &regions, &count));
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_ARGUMENT,
                      suf2_manifest_verify(manifest, 200, &manifest_policy, &creator, NULL, &regions, &count));
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_ARGUMENT,
                      suf2_manifest_verify(manifest, 200, &manifest_policy, &creator, &timestamp, NULL, &count));
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_ARGUMENT,
                      suf2_manifest_verify(manifest, 200, &manifest_policy, &creator, &timestamp, &regions, NULL));
    manifest_policy.max_regions = SUF2_MAX_REGIONS + 1;
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_ARGUMENT, verify(200));
    manifest_policy.max_regions = 2;
    const uint8_t invalid_product[SUF2_PRODUCT_NAME_SIZE] = {'a', 0, 'b'};
    manifest_policy.product_name = invalid_product;
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_ARGUMENT, verify(200));
    assert_manifest_outputs_unchanged();
}

void test_manifest_enforces_trusted_product_and_region_limits_before_lookup(void)
{
    const uint8_t other_product[SUF2_PRODUCT_NAME_SIZE] = "other";
    manifest_policy.product_name = other_product;
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_WRONG_PRODUCT, verify(200));
    manifest_policy.product_name = NULL;
    manifest_policy.max_regions = 1;
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_TOO_LARGE, verify(200));
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_TOO_LARGE, verify(SUF2_MAX_MANIFEST_SIZE + 1));
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_FORMAT, verify(0));
    assert_manifest_outputs_unchanged();
}

void test_manifest_key_failures_remain_distinct_from_crypto_failures(void)
{
    const suf2_key_result_t failures[] = {
        SUF2_KEY_NOT_FOUND, SUF2_KEY_INVALID, SUF2_KEY_INVALID_ARGUMENT, SUF2_KEY_BACKEND_FAILED
    };
    for (unsigned i = 0; i < sizeof failures / sizeof failures[0]; i++) {
        suf2_get_public_key_ExpectAnyArgsAndReturn(failures[i]);
        TEST_ASSERT_EQUAL(failures[i] == SUF2_KEY_BACKEND_FAILED ? SUF2_MANIFEST_BACKEND_FAILED :
                          SUF2_MANIFEST_KEY_UNAVAILABLE, verify(200));
        assert_manifest_outputs_unchanged();
    }
    put32(manifest + 16, 0);
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_KEY_UNAVAILABLE, verify(200));
    assert_manifest_outputs_unchanged();
}

void test_manifest_hashes_the_domain_and_unsigned_bytes_once_before_verification(void)
{
    static const uint8_t domain[] = "SUF2-REGION-MANIFEST";
    const uint8_t public_key[SUF2_PUBLIC_KEY_SIZE] = {[0] = 4, [64] = 0x21};
    const uint8_t hash[SUF2_DIGEST_SIZE] = {[0] = 0x12, [31] = 0x34};
    suf2_get_public_key_ExpectAndReturn(1, NULL, SUF2_KEY_OK);
    suf2_get_public_key_IgnoreArg_public_key();
    suf2_get_public_key_ReturnArrayThruPtr_public_key(public_key, sizeof public_key);
    suf2_sha256_start_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_update_ExpectWithArrayAndReturn(NULL, 0, domain, sizeof domain, sizeof domain, SUF2_OK);
    suf2_sha256_update_IgnoreArg_ctx();
    suf2_sha256_update_ExpectWithArrayAndReturn(NULL, 0, manifest, 136, 136, SUF2_OK);
    suf2_sha256_update_IgnoreArg_ctx();
    suf2_sha256_finish_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_finish_ReturnArrayThruPtr_digest(hash, sizeof hash);
    suf2_p256_verify_ExpectWithArrayAndReturn(public_key, sizeof public_key, hash, sizeof hash,
                                             manifest + 136, SUF2_SIGNATURE_SIZE, SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_OK, verify(200));
}

void test_manifest_hash_and_verifier_backend_failures_never_publish_views(void)
{
    for (unsigned phase = 0; phase < 4; phase++) {
        suf2_get_public_key_ExpectAnyArgsAndReturn(SUF2_KEY_OK);
        suf2_sha256_start_ExpectAnyArgsAndReturn(phase == 0 ? SUF2_E_CRYPTO_BACKEND : SUF2_OK);
        if (phase != 0) {
            suf2_sha256_update_ExpectAnyArgsAndReturn(phase == 1 ? SUF2_E_CRYPTO_BACKEND : SUF2_OK);
            if (phase != 1)
                suf2_sha256_update_ExpectAnyArgsAndReturn(phase == 2 ? SUF2_E_CRYPTO_BACKEND : SUF2_OK);
            suf2_sha256_finish_ExpectAnyArgsAndReturn(SUF2_E_CRYPTO_BACKEND);
        }
        TEST_ASSERT_EQUAL(SUF2_MANIFEST_BACKEND_FAILED, verify(200));
        assert_manifest_outputs_unchanged();
    }
    expect_signature(SUF2_E_CRYPTO_BACKEND);
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_BACKEND_FAILED, verify(200));
    assert_manifest_outputs_unchanged();
}

void test_manifest_signature_scalar_boundaries_reject_before_provider_calls(void)
{
    static const uint8_t order[32] = {
        0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51
    };
    static const uint8_t first_high_s[32] = {
        0x7f, 0xff, 0xff, 0xff, 0x80, 0, 0, 0, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa9
    };
    uint8_t *signature = manifest + 136;
    memset(signature, 0, 32);
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_SIGNATURE, verify(200));
    signature[31] = 1;
    memset(signature + 32, 0, 32);
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_SIGNATURE, verify(200));
    signature[63] = 1;
    memcpy(signature, order, sizeof order);
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_SIGNATURE, verify(200));
    memset(signature, 0, 32);
    signature[31] = 1;
    memcpy(signature + 32, order, sizeof order);
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_SIGNATURE, verify(200));
    memcpy(signature + 32, first_high_s, sizeof first_high_s);
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_INVALID_SIGNATURE, verify(200));
    signature[63]--;
    memcpy(signature, order, sizeof order);
    signature[31]--;
    expect_signature(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_MANIFEST_OK, verify(200));
}

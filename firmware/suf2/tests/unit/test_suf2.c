#include <string.h>

#include "unity.h"
#include "suf2/suf2.h"
#include "mock_suf2_crypto.h"

TEST_SOURCE_FILE("suf2.c")

static uint8_t manifest[SUF2_MANIFEST_SIZE];

static void put32(uint8_t *p, uint32_t value)
{
    for (unsigned i = 0; i < 4; i++) p[i] = (uint8_t)(value >> (8 * i));
}

void setUp(void)
{
    memset(manifest, 0, sizeof manifest);
    memcpy(manifest, "SUF2MFST", 8);
    put32(manifest + SUF2_M_LOAD_ADDRESS, 0x10011000);
    put32(manifest + SUF2_M_IMAGE_LENGTH, 257);
}

void tearDown(void) {}

void test_manifest_retains_address_and_length(void)
{
    suf2_manifest_t parsed;
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_manifest_parse(manifest, &parsed));
    TEST_ASSERT_EQUAL_HEX32(0x10011000, parsed.load_address);
    TEST_ASSERT_EQUAL_UINT32(257, parsed.image_length);
}

void test_manifest_rejects_nonzero_bytes_anywhere_in_reserved_range(void)
{
    for (unsigned offset = SUF2_M_RESERVED; offset < SUF2_M_SIGNATURE; offset++) {
        manifest[offset] = 1;
        TEST_ASSERT_EQUAL(SUF2_E_MANIFEST_FORMAT, suf2_manifest_parse(manifest, NULL));
        manifest[offset] = 0;
    }
}

void test_package_id_returns_first_sixteen_digest_bytes(void)
{
    uint8_t digest[SUF2_DIGEST_SIZE], id[SUF2_ID_SIZE];
    for (unsigned i = 0; i < sizeof digest; i++) digest[i] = (uint8_t)(i + 1);
    suf2_sha256_start_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_update_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_finish_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_finish_ReturnArrayThruPtr_digest(digest, sizeof digest);
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_package_id(manifest, id));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(digest, id, sizeof id);
}

void test_failed_hash_update_still_releases_context_and_preserves_output(void)
{
    uint8_t id[SUF2_ID_SIZE], unchanged[SUF2_ID_SIZE];
    memset(id, 0xa5, sizeof id);
    memcpy(unchanged, id, sizeof id);
    suf2_sha256_start_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_update_ExpectAnyArgsAndReturn(SUF2_E_CRYPTO_BACKEND);
    suf2_sha256_finish_ExpectAnyArgsAndReturn(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_E_CRYPTO_BACKEND, suf2_package_id(manifest, id));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(unchanged, id, sizeof id);
}

static suf2_status_t failed_read(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len)
{
    (void)ctx; (void)offset; (void)buf; (void)len;
    return SUF2_E_STORAGE;
}

void test_hash_reader_failure_is_not_reported_as_a_valid_digest(void)
{
    suf2_reader_t reader = {.read = failed_read};
    uint8_t digest[SUF2_DIGEST_SIZE];
    suf2_sha256_start_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_finish_ExpectAnyArgsAndReturn(SUF2_OK);
    TEST_ASSERT_EQUAL(SUF2_E_STORAGE, suf2_hash_image(&reader, 1, digest));
}

static uint8_t chunk[SUF2_CHUNK_SIZE];
static unsigned chunk_writes;

static suf2_status_t write_chunk(void *ctx, uint32_t index, const uint8_t *data)
{
    (void)ctx;
    TEST_ASSERT_EQUAL_UINT32(0, index);
    memcpy(chunk, data, sizeof chunk);
    chunk_writes++;
    return SUF2_OK;
}

static suf2_status_t read_chunk(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len)
{
    (void)ctx;
    if (offset > sizeof chunk || len > sizeof chunk - offset) return SUF2_E_STORAGE;
    memcpy(buf, chunk + offset, len);
    return SUF2_OK;
}

static void receive_encrypted_chunk(suf2_status_t tag_result)
{
    uint8_t bitmap[1] = {0}, fingerprints[2 * SUF2_DIGEST_SIZE], block[SUF2_BLOCK_SIZE] = {0};
    const suf2_decryption_key_t aes = {.key_id = {1}};
    const suf2_policy_t policy = {.execution_base = 0x10011000, .max_image_size = sizeof chunk,
        .decryption_keys = &aes, .decryption_key_count = 1};
    const suf2_staging_t staging = {.write_chunk = write_chunk, .read = read_chunk};
    const suf2_session_config_t config = {
        .staging = &staging, .staging_capacity = sizeof chunk, .bitmap = bitmap,
        .bitmap_size = sizeof bitmap, .policy = &policy, .fingerprints = fingerprints,
        .fingerprints_size = sizeof fingerprints,
    };
    suf2_session_t session;
    TEST_ASSERT_EQUAL(SUF2_OK, suf2_session_init(&session, &config));
    put32(block, SUF2_UF2_MAGIC_START0);
    put32(block + 4, SUF2_UF2_MAGIC_START1);
    put32(block + 8, SUF2_BLOCK_FLAGS);
    put32(block + 12, policy.execution_base);
    put32(block + 16, SUF2_PAYLOAD_SIZE);
    put32(block + 20, 1);
    put32(block + 24, 2);
    put32(block + 28, SUF2_FAMILY_ID);
    block[32] = 7;
    put32(block + 32 + SUF2_T_FLAGS, 1);
    block[32 + SUF2_T_ENCRYPTION_KEY_ID] = 1;
    put32(block + 32 + SUF2_T_USEFUL_LENGTH, 17);
    block[32 + SUF2_T_NONCE] = 2;
    memset(block + SUF2_CONTENT_OFFSET, 0xaa, 17);
    put32(block + 508, SUF2_UF2_MAGIC_END);
    uint8_t digest[SUF2_DIGEST_SIZE] = {0}, output[16], tail[1] = {0x44};
    uint8_t aad[68] = {0};
    memcpy(aad, "SUF2-CHUNK-AEAD", 16);
    aad[16] = 7;
    put32(aad + 32, 1);
    aad[36] = 1;
    put32(aad + 52, 2);
    put32(aad + 56, 0);
    put32(aad + 60, policy.execution_base);
    put32(aad + 64, 17);
    memset(output, 0x33, sizeof output);
    uint32_t written = sizeof output, final_written = sizeof tail;
    suf2_sha256_start_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_update_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_finish_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_sha256_finish_ReturnArrayThruPtr_digest(digest, sizeof digest);
    suf2_gcm_start_ExpectWithArrayAndReturn(NULL, 0, aes.key, SUF2_AES_KEY_SIZE,
        block + 32 + SUF2_T_NONCE, 12, aad, sizeof aad, sizeof aad, SUF2_OK);
    suf2_gcm_start_IgnoreArg_ctx();
    suf2_gcm_update_ExpectAnyArgsAndReturn(SUF2_OK);
    suf2_gcm_update_ReturnArrayThruPtr_output(output, sizeof output);
    suf2_gcm_update_ReturnThruPtr_written(&written);
    suf2_gcm_finish_ExpectAnyArgsAndReturn(tag_result);
    suf2_gcm_finish_ReturnArrayThruPtr_output(tail, sizeof tail);
    suf2_gcm_finish_ReturnThruPtr_written(&final_written);
    chunk_writes = 0;
    memset(chunk, 0x55, sizeof chunk);
    suf2_status_t reported;
    suf2_sector_result_t result = suf2_session_write(&session, block, &reported);
    if (tag_result == SUF2_OK) {
        TEST_ASSERT_EQUAL(SUF2_SECTOR_STAGED, result);
        TEST_ASSERT_EQUAL_UINT32(1, chunk_writes);
        TEST_ASSERT_EQUAL_UINT8_ARRAY(output, chunk, sizeof output);
        TEST_ASSERT_EQUAL_HEX8(0x44, chunk[16]);
        for (unsigned i = 17; i < sizeof chunk; i++) TEST_ASSERT_EQUAL_HEX8(0, chunk[i]);
    } else {
        TEST_ASSERT_EQUAL(SUF2_SECTOR_REJECTED, result);
        TEST_ASSERT_EQUAL(tag_result, reported);
        TEST_ASSERT_EQUAL(SUF2_STATE_FAILED, session.state);
        TEST_ASSERT_EQUAL_UINT32(0, chunk_writes);
        TEST_ASSERT_EQUAL_HEX8(0x55, chunk[0]);
    }
}

void test_chunk_decryption_binds_transport_aad_and_retains_finish_output(void)
{
    receive_encrypted_chunk(SUF2_OK);
}

void test_failed_chunk_tag_never_releases_buffered_plaintext_to_staging(void)
{
    receive_encrypted_chunk(SUF2_E_GCM_TAG);
}

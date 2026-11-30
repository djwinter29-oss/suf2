// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

#include "suf2/suf2.h"
#include "port/suf2_key_port.h"
#include "port/suf2_crypto_port.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned verified_manifests;
static unsigned decrypted_blocks;

#ifdef SUF2_FUZZ_FIXED_KEYS
static unsigned derived_keys;
/* Published development signing key; this provider is linked only into tests. */
static const uint8_t public_key[SUF2_PUBLIC_KEY_SIZE] = {
    0x04, 0xb2, 0x3d, 0x44, 0xc3, 0xc5, 0xeb, 0xff, 0xb3, 0xfc, 0x2b, 0x07, 0x55,
    0xa2, 0xab, 0x84, 0xef, 0xc7, 0x64, 0x9f, 0x34, 0x76, 0xa7, 0x49, 0xbb, 0x24,
    0xcd, 0x6e, 0xe8, 0x03, 0xc9, 0xef, 0xc8, 0x4c, 0x88, 0x91, 0x4b, 0xa2, 0xac,
    0x1e, 0x3e, 0x04, 0xb8, 0x57, 0x47, 0xe2, 0x44, 0x47, 0x81, 0x42, 0x99, 0xb9,
    0xd9, 0x3c, 0x63, 0xea, 0x17, 0xf6, 0x09, 0x9a, 0xd1, 0x89, 0xab, 0x3e, 0x23
};
#endif

suf2_key_result_t suf2_get_public_key(uint32_t id, uint8_t *key)
{
#ifdef SUF2_FUZZ_FIXED_KEYS
    if (id != 1 && id != 7 && id != UINT32_MAX) return SUF2_KEY_NOT_FOUND;
    memcpy(key, public_key, sizeof public_key);
    return SUF2_KEY_OK;
#else
    (void)id; (void)key;
    return SUF2_KEY_NOT_FOUND;
#endif
}

suf2_key_result_t suf2_get_encryption_key(uint32_t id, const uint8_t *salt, uint8_t *key)
{
#ifdef SUF2_FUZZ_FIXED_KEYS
    if (id != 1 && id != 13 && id != UINT32_MAX) return SUF2_KEY_NOT_FOUND;
    uint8_t master[SUF2_AES_KEY_SIZE];
    for (unsigned i = 0; i < sizeof master; i++) master[i] = (uint8_t)i;
    static const uint8_t info[] = "SUF2-PACKAGE-AEAD-v1";
    derived_keys++;
    return suf2_hkdf_sha256(salt, master, info, sizeof info - 1, key)
            == SUF2_OK ? SUF2_KEY_OK : SUF2_KEY_BACKEND_FAILED;
#else
    (void)id; (void)salt; (void)key;
    return SUF2_KEY_NOT_FOUND;
#endif
}

static void require(bool condition, const char *message)
{
    if (!condition) {
        fprintf(stderr, "SUF2 fuzz contract failed: %s\n", message);
        abort();
    }
}

static void verify_manifest(const uint8_t *data, uint32_t size)
{
    const suf2_manifest_policy_t manifest_policy = {.family_id = 0x12345678u, .max_regions = SUF2_MAX_REGIONS};
    const char *creator = (const char *)data;
    const uint8_t *timestamp = data;
    const suf2_manifest_region_view_t *regions = NULL;
    uint32_t count = UINT32_MAX;
    if (suf2_manifest_verify(data, size, &manifest_policy, &creator, &timestamp, &regions, &count)
            == SUF2_MANIFEST_OK)
        verified_manifests++;
    else
        require(creator == (const char *)data && timestamp == data &&
                regions == NULL && count == UINT32_MAX, "failed manifest published views");
}

static suf2_session_result_t process_block(suf2_package_crypto_session_t *session,
                                           const suf2_block_policy_t *policy, const uint8_t *packet,
                                           uint8_t *plaintext, suf2_block_metadata_t *metadata)
{
    uint8_t expected_plaintext[SUF2_BLOCK_PLAINTEXT_MAX], expected_metadata[sizeof *metadata];
    memset(plaintext, 0xa5, sizeof expected_plaintext);
    memset(metadata, 0x5a, sizeof *metadata);
    memcpy(expected_plaintext, plaintext, sizeof expected_plaintext);
    memcpy(expected_metadata, metadata, sizeof expected_metadata);
    suf2_package_crypto_session_t before;
    memcpy(&before, session, sizeof before);
    require(suf2_session_process(session, policy, NULL, plaintext, metadata) == SUF2_SESSION_INVALID_ARGUMENT,
            "missing packet was not an invalid argument");
    require(memcmp(&before, session, sizeof before) == 0 &&
            memcmp(expected_plaintext, plaintext, sizeof expected_plaintext) == 0 &&
            memcmp(expected_metadata, metadata, sizeof expected_metadata) == 0,
            "invalid arguments changed state or output");
    suf2_session_result_t result = suf2_session_process(session, policy, packet, plaintext, metadata);
    if (result != SUF2_SESSION_PROCESS_READY) {
        require(memcmp(expected_plaintext, plaintext, sizeof expected_plaintext) == 0 &&
                memcmp(expected_metadata, metadata, sizeof expected_metadata) == 0,
                "non-READY block published output");
        if (result == SUF2_SESSION_PROCESS_IGNORED || result == SUF2_SESSION_INVALID_ARGUMENT) {
            require(memcmp(&before, session, sizeof before) == 0, "ignored input changed state");
        } else {
            require(suf2_session_process(session, policy, packet, plaintext, metadata) == SUF2_SESSION_FAILED,
                    "matching rejection did not latch");
            require(memcmp(expected_plaintext, plaintext, sizeof expected_plaintext) == 0 &&
                    memcmp(expected_metadata, metadata, sizeof expected_metadata) == 0,
                    "failed session published output");
            suf2_package_crypto_session_t reset;
            suf2_block_metadata_t reset_metadata;
            memcpy(&reset, session, sizeof reset);
            suf2_package_crypto_session_clear(&reset);
            require(suf2_session_process(&reset, policy, packet, expected_plaintext, &reset_metadata) != SUF2_SESSION_FAILED,
                    "explicit clear did not reset the failure latch");
            suf2_package_crypto_session_clear(&reset);
        }
    }
    return result;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 32 * SUF2_BLOCK_SIZE) return 0;
    verify_manifest(data, (uint32_t)size);
    const suf2_block_policy_t policy = {
        .family_id = 0x12345678u, .max_blocks = 32, .max_manifest_size = SUF2_MAX_MANIFEST_SIZE,
        .image_capacity = SUF2_BLOCK_PLAINTEXT_MAX, .manifest_capacity = SUF2_BLOCK_PLAINTEXT_MAX,
    };
    suf2_package_crypto_session_t session = SUF2_PACKAGE_CRYPTO_SESSION_INITIALIZER;
    uint8_t plaintext[SUF2_BLOCK_PLAINTEXT_MAX];
    uint8_t manifest[SUF2_MAX_MANIFEST_SIZE] = {0};
    uint8_t covered[SUF2_MAX_MANIFEST_SIZE] = {0};
    uint32_t manifest_size = 0;
    suf2_block_metadata_t metadata;
    size_t blocks = size / SUF2_BLOCK_SIZE;
    if (blocks > policy.max_blocks) blocks = policy.max_blocks;
    for (size_t i = 0; i < blocks; i++) {
        if (process_block(&session, &policy, data + i * SUF2_BLOCK_SIZE, plaintext, &metadata)
                != SUF2_SESSION_PROCESS_READY)
            continue;
        if (metadata.encrypted) decrypted_blocks++;
        if (metadata.kind != SUF2_BLOCK_KIND_MANIFEST) continue;
        uint32_t offset = metadata.location.manifest_offset;
        uint32_t length = metadata.plaintext_length;
        if ((uint64_t)offset + length > sizeof manifest) continue;
        memcpy(manifest + offset, plaintext, length);
        memset(covered + offset, 1, length);
        if (offset + length > manifest_size) manifest_size = offset + length;
    }
    uint32_t coverage = 0;
    while (coverage < manifest_size && covered[coverage]) coverage++;
    if (coverage == manifest_size) verify_manifest(manifest, manifest_size);
    suf2_package_crypto_session_clear(&session);
    suf2_region_t region = SUF2_REGION_INITIALIZER;
    uint8_t digest[SUF2_DIGEST_SIZE];
    if (size && suf2_region_init(&region, (uint32_t)size) == SUF2_OK) {
        size_t first = size / 2;
        (void)suf2_region_update(&region, data, (uint32_t)first);
        (void)suf2_region_update(&region, data + first, (uint32_t)(size - first));
        (void)suf2_region_finish(&region, digest);
    }
    return 0;
}

#ifdef SUF2_FUZZ_SMOKE
int main(int argc, char **argv)
{
    uint8_t input[32 * SUF2_BLOCK_SIZE];
    for (int i = 1; i < argc; i++) {
        FILE *file = fopen(argv[i], "rb");
        if (!file) { perror(argv[i]); return 2; }
        size_t size = fread(input, 1, sizeof input, file);
        int extra = fgetc(file);
        int failed = ferror(file);
        fclose(file);
        if (failed || extra != EOF) {
            fprintf(stderr, "Cannot read bounded seed: %s\n", argv[i]);
            return 2;
        }
        LLVMFuzzerTestOneInput(input, size);
    }
    printf("verified_manifests=%u decrypted_blocks=%u derived_keys=%u\n",
           verified_manifests, decrypted_blocks, derived_keys);
    if (!verified_manifests || !decrypted_blocks || !derived_keys) {
        fputs("Seed corpus did not reach successful signature verification and GCM authentication\n", stderr);
        return 1;
    }
    return 0;
}
#endif

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

#include "suf2/suf2.h"
#include "port/suf2_key_port.h"

suf2_key_result_t suf2_get_public_key(uint32_t id, uint8_t *key)
{
    (void)id; (void)key;
    return SUF2_KEY_NOT_FOUND;
}

suf2_key_result_t suf2_get_encryption_key(uint32_t id, const uint8_t *salt, uint8_t *key)
{
    (void)id; (void)salt; (void)key;
    return SUF2_KEY_NOT_FOUND;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    const suf2_manifest_policy_t manifest_policy = {.family_id = 0x12345678u, .max_regions = SUF2_MAX_REGIONS};
    const char *creator;
    const uint8_t *timestamp;
    const suf2_manifest_region_view_t *regions;
    uint32_t count;
    if (size <= UINT32_MAX)
        (void)suf2_manifest_verify(data, (uint32_t)size, &manifest_policy,
                                   &creator, &timestamp, &regions, &count);
    const suf2_block_policy_t policy = {
        .family_id = 0x12345678u, .max_blocks = 32, .max_manifest_size = SUF2_MAX_MANIFEST_SIZE,
        .image_capacity = SUF2_BLOCK_PLAINTEXT_MAX, .manifest_capacity = SUF2_BLOCK_PLAINTEXT_MAX,
    };
    suf2_package_crypto_session_t session = SUF2_PACKAGE_CRYPTO_SESSION_INITIALIZER;
    uint8_t plaintext[SUF2_BLOCK_PLAINTEXT_MAX];
    suf2_block_metadata_t metadata;
    size_t blocks = size / SUF2_BLOCK_SIZE;
    if (blocks > policy.max_blocks) blocks = policy.max_blocks;
    for (size_t i = 0; i < blocks; i++)
        (void)suf2_session_process(&session, &policy, data + i * SUF2_BLOCK_SIZE, plaintext, &metadata);
    suf2_package_crypto_session_clear(&session);
    return 0;
}

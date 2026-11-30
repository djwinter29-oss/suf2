// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file fuzz_suf2.c
 * @brief libFuzzer entry point for bounded manifest and receiver-session inputs.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "suf2/suf2.h"

#define FUZZ_IMAGE_SIZE 8192u
#define FUZZ_BLOCK_CAPACITY 32u

static suf2_status_t stage_write(void *ctx, uint32_t offset, const uint8_t *data, uint32_t len)
{
    uint8_t *image = ctx;
    if (len > FUZZ_IMAGE_SIZE || offset > FUZZ_IMAGE_SIZE - len) return SUF2_E_STORAGE;
    memcpy(image + offset, data, len);
    return SUF2_OK;
}

static suf2_status_t stage_read(void *ctx, uint32_t offset, uint8_t *data, uint32_t len)
{
    const uint8_t *image = ctx;
    if (len > FUZZ_IMAGE_SIZE || offset > FUZZ_IMAGE_SIZE - len) return SUF2_E_STORAGE;
    memcpy(data, image + offset, len);
    return SUF2_OK;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size != 0) {
        suf2_manifest_t parsed;
        uint32_t manifest_size = size > SUF2_MAX_MANIFEST_SIZE ? SUF2_MAX_MANIFEST_SIZE : (uint32_t)size;
        (void)suf2_manifest_parse(data, manifest_size, &parsed);
    }

    uint8_t image[FUZZ_IMAGE_SIZE] = {0};
    uint8_t bitmap[SUF2_SESSION_BITMAP_BYTES(FUZZ_BLOCK_CAPACITY)] = {0};
    suf2_block_t blocks[FUZZ_BLOCK_CAPACITY];
    suf2_session_t session;
    const suf2_policy_t policy = {
        .max_regions = SUF2_MAX_REGIONS,
        .family_id = 0x12345678u,
    };
    const suf2_target_t target = {
        .execution_base = 0x10000000u,
        .max_image_size = FUZZ_IMAGE_SIZE,
    };
    const suf2_staging_t staging = {
        .ctx = image,
        .write = stage_write,
        .read = stage_read,
    };
    const suf2_session_config_t config = {
        .staging = &staging,
        .policy = &policy,
        .target = &target,
        .bitmap = bitmap,
        .bitmap_size = sizeof bitmap,
        .blocks = blocks,
        .blocks_capacity = FUZZ_BLOCK_CAPACITY,
    };
    if (suf2_session_init(&session, &config) != SUF2_OK) return 0;

    size_t block_count = size / SUF2_BLOCK_SIZE;
    if (block_count > FUZZ_BLOCK_CAPACITY) block_count = FUZZ_BLOCK_CAPACITY;
    for (size_t i = 0; i < block_count; i++) {
        suf2_status_t status;
        (void)suf2_session_write(&session, data + i * SUF2_BLOCK_SIZE, &status);
    }

    suf2_session_info_t info;
    if (suf2_session_get_info(&session, &info) == SUF2_OK && info.state == SUF2_STATE_COMPLETE)
        (void)suf2_verify_candidate(&session, &policy, &target);
    return 0;
}

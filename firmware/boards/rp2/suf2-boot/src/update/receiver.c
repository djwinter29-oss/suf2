// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
#include "receiver.h"
#include "image_verify.h"
#include "internal.h"

#include <string.h>

static bool bit_get(const uint8_t *bits, uint32_t i)
{
    return (bits[i >> 3] >> (i & 7)) & 1u;
}

static void bit_set(uint8_t *bits, uint32_t i)
{
    bits[i >> 3] |= (uint8_t)(1u << (i & 7));
}

suf2_status_t boot_session_init(boot_session_t *s, const boot_session_config_t *cfg)
{
    if (!s || !cfg || !cfg->staging || !cfg->staging->write || !cfg->staging->read ||
        !cfg->bitmap || !cfg->blocks ||
        boot_internal_check_policy_arguments(cfg->policy, cfg->target) != SUF2_OK)
        return SUF2_E_ARGUMENT;
    uint32_t capacity = cfg->bitmap_size > UINT32_MAX / 8u ? UINT32_MAX : cfg->bitmap_size * 8u;
    if (capacity > cfg->blocks_capacity) capacity = cfg->blocks_capacity;
    if (capacity < 2) return SUF2_E_ARGUMENT;
    *s = (boot_session_t){
        .cfg = *cfg,
        .block_policy = {
            .family_id = cfg->policy->family_id, .max_blocks = capacity,
            .max_manifest_size = boot_internal_policy_manifest_limit(cfg->policy),
            .image_capacity = SUF2_BLOCK_PLAINTEXT_MAX, .manifest_capacity = SUF2_BLOCK_PLAINTEXT_MAX,
            .require_encryption = cfg->policy->require_encryption,
        },
    };
    return SUF2_OK;
}

void boot_session_reset(boot_session_t *s)
{
    boot_session_config_t cfg = s->cfg;
    suf2_block_policy_t policy = s->block_policy;
    suf2_package_crypto_session_clear(&s->crypto);
    *s = (boot_session_t){.cfg = cfg, .block_policy = policy};
}

suf2_status_t boot_session_abort(boot_session_t *s, suf2_status_t cause)
{
    if (!s || cause == SUF2_OK) return SUF2_E_ARGUMENT;
    suf2_package_crypto_session_clear(&s->crypto);
    s->verified = false;
    s->state = BOOT_STATE_FAILED;
    s->error = cause;
    return SUF2_OK;
}

static suf2_status_t process_status(suf2_session_result_t result)
{
    switch (result) {
    case SUF2_SESSION_PROCESS_READY: return SUF2_OK;
    case SUF2_SESSION_INVALID_ARGUMENT: return SUF2_E_ARGUMENT;
    case SUF2_SESSION_INVALID_FORMAT: return SUF2_E_BLOCK_FORMAT;
    case SUF2_SESSION_OUT_OF_BOUNDS: return SUF2_E_BLOCK_BOUNDS;
    case SUF2_SESSION_INVALID_PADDING: return SUF2_E_PADDING;
    case SUF2_SESSION_PACKAGE_MISMATCH: return SUF2_E_PACKAGE_MISMATCH;
    case SUF2_SESSION_ENCRYPTION_REQUIRED: return SUF2_E_POLICY_ENCRYPTION_REQUIRED;
    case SUF2_SESSION_KEY_UNAVAILABLE: return SUF2_E_UNKNOWN_KEY;
    case SUF2_SESSION_INVALID_TAG: return SUF2_E_GCM_TAG;
    case SUF2_SESSION_FAILED: return SUF2_E_SESSION_FAILED;
    default: return SUF2_E_CRYPTO_BACKEND;
    }
}

static suf2_status_t compare_duplicate(const boot_session_t *s, const boot_block_t *old,
                                        const boot_block_t *block, const uint8_t *data)
{
    if (old->target != block->target || old->useful != block->useful ||
        old->kind != block->kind || old->encrypted != block->encrypted)
        return SUF2_E_CONFLICTING_DUPLICATE;
    if (block->kind == SUF2_BLOCK_KIND_MANIFEST)
        return boot_internal_equal_ct(s->manifest + block->target, data, block->useful) ?
               SUF2_OK : SUF2_E_CONFLICTING_DUPLICATE;
    uint8_t previous[128];
    suf2_status_t status = SUF2_OK;
    const boot_staging_t *staging = s->cfg.staging;
    for (uint32_t offset = 0; offset < block->useful;) {
        uint32_t length = block->useful - offset;
        if (length > sizeof previous) length = sizeof previous;
        if (staging->read(staging->ctx, block->target - s->cfg.target->execution_base + offset,
                          previous, length) != SUF2_OK) {
            status = SUF2_E_STORAGE;
            break;
        }
        if (!boot_internal_equal_ct(previous, data + offset, length)) {
            status = SUF2_E_CONFLICTING_DUPLICATE;
            break;
        }
        offset += length;
    }
    boot_internal_erase(previous, sizeof previous);
    return status;
}

static suf2_status_t accept_fragment(boot_session_t *s, uint32_t offset, const uint8_t *data, uint32_t length)
{
    if (s->manifest_length && (uint64_t)offset + length > s->manifest_length) return SUF2_E_BLOCK_BOUNDS;
    for (uint32_t i = offset; i < offset + length; i++)
        if (bit_get(s->manifest_cover, i)) return SUF2_E_COVERAGE;
    memcpy(s->manifest + offset, data, length);
    for (uint32_t i = offset; i < offset + length; i++) bit_set(s->manifest_cover, i);
    s->manifest_covered += length;
    if (offset + length > s->manifest_extent) s->manifest_extent = offset + length;
    if (!s->manifest_length && bit_get(s->manifest_cover, 20) && bit_get(s->manifest_cover, 21) &&
        bit_get(s->manifest_cover, 22) && bit_get(s->manifest_cover, 23)) {
        uint32_t regions = boot_internal_rd32(s->manifest + 20);
        if (!regions || regions > s->cfg.policy->max_regions) return SUF2_E_MANIFEST_FORMAT;
        s->manifest_length = SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE * regions;
    }
    if (s->manifest_length && s->manifest_extent > s->manifest_length) return SUF2_E_BLOCK_BOUNDS;
    return SUF2_OK;
}

static boot_sector_result_t receive(boot_session_t *s, const uint8_t *packet,
                                    uint8_t *plaintext, suf2_status_t *status)
{
    /* Closed/failed collection is checked before the crypto context is used. */
    if (boot_internal_rd32(packet) != SUF2_MAGIC_START0 || boot_internal_rd32(packet + 4) != SUF2_MAGIC_START1 ||
        boot_internal_rd32(packet + 508) != SUF2_MAGIC_END ||
        !(boot_internal_rd32(packet + 8) & SUF2_UF2_FLAG_FAMILY_ID) ||
        boot_internal_rd32(packet + 28) != s->cfg.policy->family_id)
        return BOOT_SECTOR_IGNORED;
    if (s->state == BOOT_STATE_COMPLETE) return BOOT_SECTOR_IGNORED;
    if (s->state == BOOT_STATE_FAILED) { *status = SUF2_E_SESSION_FAILED; return BOOT_SECTOR_REJECTED; }

    uint32_t flags = boot_internal_rd32(packet + 36), useful = boot_internal_rd32(packet + 32);
    uint32_t address = boot_internal_rd32(packet + 12);
    const boot_target_t *target = s->cfg.target;
    if ((flags == SUF2_TRANSPORT_IMAGE || flags == SUF2_TRANSPORT_IMAGE_ENCRYPTED) &&
        useful >= 1 && useful <= SUF2_MAX_CONTENT && (uint64_t)address + useful <= SUF2_ADDRESS_LIMIT &&
        (address < target->execution_base ||
         (uint64_t)address + useful > (uint64_t)target->execution_base + target->max_image_size)) {
        *status = SUF2_E_POLICY_ADDRESS;
        return BOOT_SECTOR_REJECTED;
    }
    suf2_block_metadata_t metadata;
    suf2_session_result_t processed = suf2_session_process(&s->crypto, &s->block_policy, packet, plaintext, &metadata);
    if (processed == SUF2_SESSION_PROCESS_IGNORED) return BOOT_SECTOR_IGNORED;
    *status = process_status(processed);
    if (*status != SUF2_OK) {
        if (processed == SUF2_SESSION_KEY_UNAVAILABLE && !s->cfg.policy->has_decryption_key)
            *status = SUF2_E_NO_DECRYPTION_KEY;
        return BOOT_SECTOR_REJECTED;
    }
    boot_block_t block = {
        .target = metadata.kind == SUF2_BLOCK_KIND_MANIFEST ?
                  metadata.location.manifest_offset : metadata.location.image_address,
        .useful = (uint16_t)metadata.plaintext_length,
        .kind = (uint8_t)metadata.kind,
        .encrypted = metadata.encrypted,
    };
    if (s->state == BOOT_STATE_IDLE) {
        s->num_blocks = metadata.num_blocks;
        memset(s->cfg.bitmap, 0, BOOT_SESSION_BITMAP_BYTES(s->num_blocks));
        s->state = BOOT_STATE_COLLECTING;
    }
    if (bit_get(s->cfg.bitmap, metadata.block_no)) {
        *status = compare_duplicate(s, &s->cfg.blocks[metadata.block_no], &block, plaintext);
        return *status == SUF2_OK ? BOOT_SECTOR_DUPLICATE : BOOT_SECTOR_REJECTED;
    }
    if (block.kind == SUF2_BLOCK_KIND_MANIFEST) {
        *status = accept_fragment(s, block.target, plaintext, block.useful);
    } else {
        const boot_staging_t *staging = s->cfg.staging;
        if (s->image_bytes + block.useful > target->max_image_size) {
            *status = SUF2_E_POLICY_SIZE;
        } else {
            if (!s->began) {
                s->began = true;
                if (staging->begin) *status = staging->begin(staging->ctx);
            }
            if (*status == SUF2_OK &&
                staging->write(staging->ctx, block.target - target->execution_base, plaintext, block.useful) != SUF2_OK)
                *status = SUF2_E_STORAGE;
        }
    }
    if (*status != SUF2_OK) return BOOT_SECTOR_REJECTED;
    bit_set(s->cfg.bitmap, metadata.block_no);
    s->cfg.blocks[metadata.block_no] = block;
    if (block.kind == SUF2_BLOCK_KIND_IMAGE) { s->image_blocks++; s->image_bytes += block.useful; }
    else s->manifest_blocks++;
    if (++s->received == s->num_blocks) {
        s->state = BOOT_STATE_COMPLETE;
        suf2_package_crypto_session_clear(&s->crypto);
    }
    return BOOT_SECTOR_STAGED;
}

boot_sector_result_t boot_session_write(boot_session_t *s, const uint8_t *packet, suf2_status_t *status)
{
    suf2_status_t cause = SUF2_OK;
    if (!s || !packet) {
        if (status) *status = SUF2_E_ARGUMENT;
        return BOOT_SECTOR_REJECTED;
    }
    uint8_t plaintext[SUF2_MAX_CONTENT];
    boot_sector_result_t result = receive(s, packet, plaintext, &cause);
    boot_internal_erase(plaintext, sizeof plaintext);
    if (result == BOOT_SECTOR_REJECTED && s->state != BOOT_STATE_FAILED) boot_session_abort(s, cause);
    if (status) *status = cause;
    return result;
}

static suf2_status_t check_image_map(const boot_session_t *s, const boot_manifest_t *info)
{
    uint32_t region = 0;
    uint64_t cursor = boot_region_start(info, 0);
    for (uint32_t i = 0; i < s->num_blocks; i++) {
        const boot_block_t *block = &s->cfg.blocks[i];
        if (block->kind != SUF2_BLOCK_KIND_IMAGE) continue;
        uint64_t end = (uint64_t)boot_region_start(info, region) + boot_region_length(info, region);
        if (cursor == end) {
            if (++region == info->region_count) return SUF2_E_COVERAGE;
            cursor = boot_region_start(info, region);
            end = (uint64_t)boot_region_start(info, region) + boot_region_length(info, region);
        }
        if (block->target != cursor || cursor + block->useful > end) return SUF2_E_COVERAGE;
        cursor += block->useful;
    }
    return region + 1 == info->region_count &&
           cursor == (uint64_t)boot_region_start(info, region) + boot_region_length(info, region) ?
           SUF2_OK : SUF2_E_COVERAGE;
}

suf2_status_t boot_verify_candidate(boot_session_t *s, boot_manifest_t *out)
{
    if (!s || s->state != BOOT_STATE_COMPLETE) return SUF2_E_ARGUMENT;
    const boot_policy_t *policy = s->cfg.policy;
    const boot_target_t *target = s->cfg.target;
    suf2_status_t status = SUF2_OK;
    boot_manifest_t info;
    if (!s->manifest_blocks || !s->image_blocks) status = SUF2_E_BLOCK_COUNT;
    else if (!s->manifest_length || s->manifest_covered != s->manifest_length) status = SUF2_E_COVERAGE;
    else status = boot_internal_verify_manifest(s->manifest, s->manifest_length, policy, target, &info);
    if (status == SUF2_OK &&
        (s->manifest_length < s->manifest_blocks ||
         s->manifest_length > (uint64_t)SUF2_MAX_CONTENT * s->manifest_blocks ||
         info.region_count > s->image_blocks || s->image_blocks > info.included_length ||
         info.included_length > (uint64_t)SUF2_MAX_CONTENT * s->image_blocks ||
         s->image_bytes != info.included_length))
        status = SUF2_E_BLOCK_COUNT;
    if (status == SUF2_OK) status = check_image_map(s, &info);
    if (status == SUF2_OK) {
        boot_reader_t image = {s->cfg.staging->ctx, s->cfg.staging->read};
        status = boot_internal_verify_regions(&info, target, &image);
    }
    if (status != SUF2_OK) boot_session_abort(s, status);
    else {
        s->verified = true;
        if (out) *out = info;
    }
    return status;
}

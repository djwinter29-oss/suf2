// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

#include "image_check.h"
#include "update_helpers.h"
#include <string.h>

suf2_status_t boot_package_id(const uint8_t *manifest, uint32_t length, uint8_t id[16])
{
    uint8_t digest[SUF2_DIGEST_SIZE];
    if (!manifest || !id || !length) return SUF2_E_ARGUMENT;
    suf2_status_t st = boot_internal_sha256(manifest, length, NULL, 0, digest);
    if (st == SUF2_OK) memcpy(id, digest, 16);
    return st;
}

suf2_status_t boot_internal_hash_range(const boot_reader_t *reader, uint32_t offset, uint32_t length,
                                       uint8_t digest[SUF2_DIGEST_SIZE])
{
    uint8_t buf[256];
    suf2_region_t ctx = SUF2_REGION_INITIALIZER;
    if (!reader || !reader->read || !digest || offset > UINT32_MAX - length) return SUF2_E_ARGUMENT;
    suf2_status_t st = suf2_region_init(&ctx, length);
    if (st != SUF2_OK) return st;
    for (uint32_t done = 0; done < length && st == SUF2_OK;) {
        uint32_t n = length - done < sizeof buf ? length - done : (uint32_t)sizeof buf;
        st = reader->read(reader->ctx, offset + done, buf, n);
        if (st != SUF2_OK) st = SUF2_E_STORAGE;
        else st = suf2_region_update(&ctx, buf, n);
        done += n;
    }
    suf2_status_t fin = suf2_region_finish(&ctx, st == SUF2_OK ? digest : NULL);
    return st != SUF2_OK ? st : fin;
}

suf2_status_t boot_internal_check_policy_arguments(const boot_policy_t *p, const boot_target_t *target)
{
    if (!p || !target || !target->max_image_size || !p->max_regions || p->max_regions > SUF2_MAX_REGIONS ||
        (p->key_count && !p->keys) || (p->master_key_count && !p->master_keys) ||
        (uint64_t)target->execution_base + target->max_image_size > SUF2_ADDRESS_LIMIT)
        return SUF2_E_ARGUMENT;
    for (size_t i = 0; i < p->key_count; i++) {
        if (!p->keys[i].id) return SUF2_E_ARGUMENT;
        for (size_t j = 0; j < i; j++)
            if (p->keys[i].id == p->keys[j].id) return SUF2_E_ARGUMENT;
    }
    for (size_t i = 0; i < p->master_key_count; i++) {
        if (!p->master_keys[i].id) return SUF2_E_ARGUMENT;
        for (size_t j = 0; j < i; j++)
            if (p->master_keys[i].id == p->master_keys[j].id) return SUF2_E_ARGUMENT;
    }
    return SUF2_OK;
}

static suf2_status_t manifest_status(suf2_manifest_result_t result)
{
    switch (result) {
    case SUF2_MANIFEST_OK: return SUF2_OK;
    case SUF2_MANIFEST_INVALID_ARGUMENT: return SUF2_E_ARGUMENT;
    case SUF2_MANIFEST_INVALID_FORMAT: return SUF2_E_MANIFEST_FORMAT;
    case SUF2_MANIFEST_WRONG_PRODUCT: return SUF2_E_POLICY_PRODUCT;
    case SUF2_MANIFEST_WRONG_FAMILY: return SUF2_E_POLICY_FAMILY;
    case SUF2_MANIFEST_TOO_LARGE: return SUF2_E_POLICY_SIZE;
    case SUF2_MANIFEST_KEY_UNAVAILABLE: return SUF2_E_UNKNOWN_KEY;
    case SUF2_MANIFEST_INVALID_SIGNATURE: return SUF2_E_SIGNATURE;
    case SUF2_MANIFEST_BACKEND_FAILED: return SUF2_E_CRYPTO_BACKEND;
    case SUF2_MANIFEST_VERSION_TOO_OLD: return SUF2_E_POLICY_SIZE;
    }
    return SUF2_E_CRYPTO_BACKEND;
}

suf2_status_t boot_internal_verify_manifest(const uint8_t *m, uint32_t length, const boot_policy_t *p,
                                             const boot_target_t *target, boot_manifest_t *info)
{
    suf2_status_t st = boot_internal_check_policy_arguments(p, target);
    if (st != SUF2_OK) return st;
    const suf2_manifest_policy_t policy = {
        .family_id = p->family_id, .max_regions = p->max_regions, .product_name = p->product_name,
    };
    const char *creator;
    const uint8_t *timestamp;
    const suf2_manifest_region_view_t *regions;
    uint32_t count;
    st = manifest_status(suf2_manifest_verify(m, length, &policy, &creator, &timestamp, &regions, &count));
    if (st != SUF2_OK) return st;
    *info = (boot_manifest_t){.regions = regions, .region_count = count};
    uint64_t window_end = (uint64_t)target->execution_base + target->max_image_size;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t start = boot_region_start(info, i), length = boot_region_length(info, i);
        info->included_length += length;
        if (start < target->execution_base || (uint64_t)start + length > window_end ||
            (target->region_alignment > 1 &&
             (start - target->execution_base) % target->region_alignment))
            return SUF2_E_POLICY_ADDRESS;
    }
    return p->profile_check ? p->profile_check(p->profile_ctx, info, target) : SUF2_OK;
}

suf2_status_t boot_internal_verify_regions(const boot_manifest_t *info, const boot_target_t *target,
                                           const boot_reader_t *image)
{
    uint8_t digest[SUF2_DIGEST_SIZE];
    for (uint32_t i = 0; i < info->region_count; i++) {
        suf2_status_t st = boot_internal_hash_range(image, boot_region_start(info, i) - target->execution_base,
                                                   boot_region_length(info, i), digest);
        if (st != SUF2_OK) return st;
        if (!boot_internal_equal_ct(digest, info->regions[i] + 8, sizeof digest)) return SUF2_E_PLAINTEXT_DIGEST;
    }
    return SUF2_OK;
}

suf2_status_t boot_verify_image(const uint8_t *m, uint32_t length, const boot_policy_t *p,
                                 const boot_target_t *target, const boot_reader_t *image,
                                 boot_manifest_t *out)
{
    boot_manifest_t info;
    if (!m || !p || !target || !image || !image->read) return SUF2_E_ARGUMENT;
    suf2_status_t st = boot_internal_verify_manifest(m, length, p, target, &info);
    if (st == SUF2_OK) st = boot_internal_verify_regions(&info, target, image);
    if (st == SUF2_OK && out) *out = info;
    return st;
}


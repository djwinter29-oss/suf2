// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_verify.c
 * @brief Manifest, policy, signature and image-digest verification.
 */
#include "suf2/suf2_verification.h"

#include <string.h>

#include "suf2/suf2_crypto.h"
#include "suf2_common.h"
#include "suf2_verify.h"

/** @brief Domain-separation prefix included in the manifest signature hash. */
static const char k_sign_domain[] = "SUF2-REGION-MANIFEST";
/** @brief P-256 group order minus one, encoded as a 32-byte big-endian value. */
static const uint8_t k_n_minus_1[32] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x50};
/** @brief Maximum accepted low-S value, `(n - 1) / 2`, big-endian. */
static const uint8_t k_half_n[32] = {
    0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42, 0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8};

/**
 * @brief Validate protected local policy and target configuration.
 * @param p Product, family, key, and acceptance settings.
 * @param target Execution window and per-region alignment.
 * @return SUF2_OK when all required values are usable; otherwise
 *         SUF2_E_ARGUMENT.
 */
suf2_status_t suf2_internal_check_policy_arguments(const suf2_policy_t *p, const suf2_target_t *target)
{
    if (!p || !target || !target->max_image_size || p->max_regions == 0 || p->max_regions > SUF2_MAX_REGIONS ||
        (p->key_count && !p->keys) || (p->master_key_count && !p->master_keys) ||
        (uint64_t)target->execution_base + target->max_image_size > SUF2_ADDRESS_LIMIT)
        return SUF2_E_ARGUMENT;
    for (size_t i = 0; i < p->key_count; i++) {
        if (p->keys[i].id == 0) return SUF2_E_ARGUMENT;
        for (size_t j = 0; j < i; j++) {
            if (p->keys[i].id == p->keys[j].id) return SUF2_E_ARGUMENT;
        }
    }
    for (size_t i = 0; i < p->master_key_count; i++) {
        if (p->master_keys[i].id == 0) return SUF2_E_ARGUMENT;
        for (size_t j = 0; j < i; j++) {
            if (p->master_keys[i].id == p->master_keys[j].id) return SUF2_E_ARGUMENT;
        }
    }
    return SUF2_OK;
}

/**
 * @brief Apply product, family, region-count, and target-window rules.
 * @param info Parsed manifest fields.
 * @param p Protected local acceptance policy.
 * @param target Protected target address window.
 * @return SUF2_OK when the manifest matches; otherwise the relevant policy
 *         status.
 */
static suf2_status_t check_policy(const suf2_manifest_t *info, const suf2_policy_t *p,
                                  const suf2_target_t *target)
{
    if (info->family_id != p->family_id) return SUF2_E_POLICY_FAMILY;
    if (memcmp(info->product_name, p->product_name, SUF2_PRODUCT_NAME_SIZE) != 0) return SUF2_E_POLICY_PRODUCT;
    if (info->length > suf2_internal_policy_manifest_limit(p) || info->region_count > p->max_regions)
        return SUF2_E_POLICY_SIZE;
    uint64_t window_end = (uint64_t)target->execution_base + target->max_image_size;
    for (uint32_t j = 0; j < info->region_count; j++) {
        const suf2_region_t *r = &info->regions[j];
        if (r->start < target->execution_base || (uint64_t)r->start + r->length > window_end)
            return SUF2_E_POLICY_ADDRESS;
        if (target->region_alignment > 1 &&
            (r->start - target->execution_base) % target->region_alignment)
            return SUF2_E_POLICY_ADDRESS;
    }
    return SUF2_OK;
}

/**
 * @brief Validate low-S signature encoding and verify the signed manifest.
 * @param m Serialized manifest whose structure has already been parsed.
 * @param length Exact manifest length.
 * @param info Parsed fields, including the signing-key identifier.
 * @param p Protected set of trusted signing keys.
 * @return SUF2_OK for a valid signature; otherwise an unknown-key, signature,
 *         or crypto-backend status.
 */
static suf2_status_t check_signature(const uint8_t *m, uint32_t length, const suf2_manifest_t *info,
                                     const suf2_policy_t *p)
{
    const uint8_t *key = NULL;
    const uint8_t *sig = m + length - SUF2_SIGNATURE_SIZE;
    uint8_t hash[SUF2_DIGEST_SIZE];
    for (size_t i = 0; i < p->key_count; i++) {
        if (p->keys[i].id == info->signing_key_id) {
            key = p->keys[i].public_key;
            break;
        }
    }
    if (!key || info->signing_key_id == 0) return SUF2_E_UNKNOWN_KEY;
    /* 1 <= r <= n-1 and 1 <= s <= (n-1)/2 (section 7.1). */
    if (suf2_internal_all_zero(sig, 32) || suf2_internal_cmp32(sig, k_n_minus_1) > 0) return SUF2_E_SIGNATURE;
    if (suf2_internal_all_zero(sig + 32, 32) || suf2_internal_cmp32(sig + 32, k_half_n) > 0) return SUF2_E_SIGNATURE;
    /* Hash the signed message once; the backend takes the hash. */
    suf2_sha256_t ctx;
    suf2_status_t st = suf2_sha256_start(&ctx);
    if (st != SUF2_OK) return st;
    st = suf2_sha256_update(&ctx, (const uint8_t *)k_sign_domain, sizeof k_sign_domain);
    if (st == SUF2_OK) st = suf2_sha256_update(&ctx, m, length - SUF2_SIGNATURE_SIZE);
    suf2_status_t fin = suf2_sha256_finish(&ctx, hash);
    if (st != SUF2_OK) return st;
    if (fin != SUF2_OK) return fin;
    return suf2_p256_verify(key, hash, sig);
}

/**
 * @brief Parse a manifest and enforce local policy, target, and signature.
 * @param m Serialized manifest bytes.
 * @param length Available manifest length in bytes.
 * @param p Protected local policy.
 * @param target Protected target address window.
 * @param info Destination for decoded fields.
 * @return SUF2_OK when authorized, otherwise the specific validation error.
 */
suf2_status_t suf2_internal_verify_manifest(const uint8_t *m, uint32_t length, const suf2_policy_t *p,
                                             const suf2_target_t *target, suf2_manifest_t *info)
{
    suf2_status_t st = suf2_internal_check_policy_arguments(p, target);
    if (st != SUF2_OK) return st;
    if (length > suf2_internal_policy_manifest_limit(p)) return SUF2_E_POLICY_SIZE;
    st = suf2_manifest_parse(m, length, info);
    if (st == SUF2_OK) st = check_policy(info, p, target);
    if (st == SUF2_OK) st = check_signature(m, length, info, p);
    if (st == SUF2_OK && p->profile_check) st = p->profile_check(p->profile_ctx, info, target);
    return st;
}

/**
 * @brief Hash and compare each signed plaintext region.
 * @param info Parsed and authorized manifest fields.
 * @param target Target base used to map addresses to reader offsets.
 * @param image Reader for plaintext image bytes.
 * @return SUF2_OK when all region hashes match; otherwise a reader, crypto, or
 *         digest-mismatch status.
 */
suf2_status_t suf2_internal_verify_regions(const suf2_manifest_t *info, const suf2_target_t *target,
                                           const suf2_reader_t *image)
{
    uint8_t digest[SUF2_DIGEST_SIZE];
    for (uint32_t j = 0; j < info->region_count; j++) {
        const suf2_region_t *r = &info->regions[j];
        suf2_status_t st = suf2_internal_hash_range(image, r->start - target->execution_base, r->length, digest);
        if (st != SUF2_OK) return st;
        if (!suf2_internal_equal_ct(digest, r->digest, SUF2_DIGEST_SIZE)) return SUF2_E_PLAINTEXT_DIGEST;
    }
    return SUF2_OK;
}

/**
 * @brief Verify a manifest and every corresponding stored plaintext region.
 * @param m Serialized manifest bytes.
 * @param length Number of bytes in @p m.
 * @param p Protected local acceptance policy and keys.
 * @param target Protected target address window.
 * @param image Reader for the candidate or installed image.
 * @param out Optional destination for decoded manifest fields.
 * @return SUF2_OK when authorization and all region hashes pass; otherwise
 *         the specific argument, policy, signature, storage, or digest error.
 */
suf2_status_t suf2_verify_stored(const uint8_t *m, uint32_t length, const suf2_policy_t *p,
                                 const suf2_target_t *target, const suf2_reader_t *image,
                                 suf2_manifest_t *out)
{
    suf2_manifest_t info;
    if (!m || !p || !target || !image || !image->read) return SUF2_E_ARGUMENT;
    suf2_status_t st = suf2_internal_verify_manifest(m, length, p, target, &info);
    if (st == SUF2_OK) st = suf2_internal_verify_regions(&info, target, image);
    if (st == SUF2_OK && out) *out = info;
    return st;
}

/**
 * @brief Reverify the retained manifest and installed image before boot.
 * @param m Exact retained manifest bytes.
 * @param length Number of bytes in @p m.
 * @param p Protected local boot policy and trusted keys.
 * @param target Protected target address window.
 * @param image Reader over the bytes that will execute.
 * @param out Optional destination for decoded manifest fields.
 * @return SUF2_OK when the manifest and installed region bytes verify;
 *         otherwise the relevant verification status.
 */
suf2_status_t suf2_verify_boot(const uint8_t *m, uint32_t length, const suf2_policy_t *p,
                               const suf2_target_t *target, const suf2_reader_t *image,
                               suf2_manifest_t *out)
{
    return suf2_verify_stored(m, length, p, target, image, out);
}


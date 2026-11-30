// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_manifest.c
 * @brief Serialized manifest validation and authentication with borrowed outputs.
 *
 * Authenticated views refer to the unchanged input buffer. Image coverage,
 * region digest checks, and destination authorization belong to the caller.
 * See the [cryptographic construction](../../../docs/spec/suf2-specification.md#7-cryptographic-construction).
 */
#include "suf2/suf2_manifest.h"
#include "port/suf2_key_port.h"
#include "suf2_common.h"
#include "suf2_format.h"

#include <string.h>

/** @brief Manifest-signature domain separator, including its terminating NUL byte. */
static const char k_sign_domain[] = "SUF2-REGION-MANIFEST";
/** @brief Big-endian P-256 subgroup order minus one, the maximum valid r scalar. */
static const uint8_t k_n_minus_1[32] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84, 0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x50};
/** @brief Big-endian floor of half the P-256 subgroup order, the maximum low-S scalar. */
static const uint8_t k_half_n[32] = {
    0x7F, 0xFF, 0xFF, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xDE, 0x73, 0x7D, 0x56, 0xD3, 0x8B, 0xCF, 0x42, 0x79, 0xDC, 0xE5, 0x61, 0x7E, 0x31, 0x92, 0xA8};

/**
 * @brief Compare public big-endian scalars with data-dependent early exit.
 * @param a First readable 32-byte scalar.
 * @param b Second readable 32-byte scalar.
 * @return -1, 0, or 1 when @p a is less than, equal to, or greater than @p b.
 */
static int cmp32(const uint8_t *a, const uint8_t *b)
{
    for (size_t i = 0; i < 32; i++)
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    return 0;
}

/**
 * @brief Validate a printable-ASCII name followed only by zero padding.
 * @param p Readable fixed-width name field.
 * @param size Field capacity in bytes.
 * @param terminated Whether a NUL byte must occur within the field.
 * @return true for a printable prefix with valid padding; false otherwise.
 *
 * An empty name is accepted. A completely printable field is accepted only
 * when @p terminated is false.
 */
static bool name_ok(const uint8_t *p, size_t size, bool terminated)
{
    size_t i = 0;
    while (i < size && p[i] >= 0x20 && p[i] <= 0x7e) i++;
    return (!terminated || i < size) && suf2_internal_all_zero(p + i, size - i);
}

/** @brief Decode an authenticated region's start without native alignment. */
uint32_t suf2_manifest_region_start(const suf2_manifest_region_view_t region)
{
    return suf2_internal_rd32(region);
}

/** @brief Decode an authenticated region's exact plaintext length. */
uint32_t suf2_manifest_region_length(const suf2_manifest_region_view_t region)
{
    return suf2_internal_rd32(region + 4);
}

/** @brief Borrow the digest bytes from an authenticated serialized region. */
const uint8_t *suf2_manifest_region_digest(const suf2_manifest_region_view_t region)
{
    return region + 8;
}

/**
 * @brief Validate manifest structure and policy, then authenticate its low-S signature.
 * @param m Readable serialized manifest buffer, unchanged during verification.
 * @param length Available manifest length in bytes.
 * @param p Trusted family, optional product/version policy, and region-count limit.
 * @param creator Receives a borrowed NUL-terminated creator-name pointer.
 * @param timestamp Receives a borrowed pointer to the serialized timestamp.
 * @param regions Receives a borrowed view of the serialized region table.
 * @param region_count Receives the authenticated number of region entries.
 * @return SUF2_MANIFEST_OK on successful authentication and policy checks;
 *         otherwise the specific argument, format, policy, key, or crypto error.
 *
 * All pointers are required. Output values remain unchanged on failure.
 * The caller keeps output storage separate from the input and retains the
 * manifest buffer unchanged for the lifetime of the borrowed views.
 * Authentication does not verify image bytes or authorize their destination.
 */
suf2_manifest_result_t suf2_manifest_verify(const uint8_t *m, uint32_t length,
                                            const suf2_manifest_policy_t *p,
                                            const char **creator, const uint8_t **timestamp,
                                            const suf2_manifest_region_view_t **regions,
                                            uint32_t *region_count)
{
    if (!m || !p || !creator || !timestamp || !regions || !region_count ||
        !p->max_regions || p->max_regions > SUF2_MAX_REGIONS ||
        (p->product_name && !name_ok(p->product_name, SUF2_PRODUCT_NAME_SIZE, false)))
        return SUF2_MANIFEST_INVALID_ARGUMENT;
    if (length > SUF2_MAX_MANIFEST_SIZE) return SUF2_MANIFEST_TOO_LARGE;
    if (length < SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE || memcmp(m, "SUF2", 4))
        return SUF2_MANIFEST_INVALID_FORMAT;
    uint32_t count = suf2_internal_rd32(m + 20);
    if (!count) return SUF2_MANIFEST_INVALID_FORMAT;
    if (count > SUF2_MAX_REGIONS || count > p->max_regions) return SUF2_MANIFEST_TOO_LARGE;
    if (length != SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE * count ||
        !name_ok(m + 4, SUF2_PRODUCT_NAME_SIZE, false) ||
        !name_ok(m + 32, SUF2_CREATOR_NAME_SIZE, true))
        return SUF2_MANIFEST_INVALID_FORMAT;
    uint64_t total = 0, previous_end = 0;
    for (uint32_t i = 0; i < count; i++) {
        const uint8_t *entry = m + SUF2_MANIFEST_HEADER_SIZE + SUF2_REGION_ENTRY_SIZE * i;
        uint32_t start = suf2_internal_rd32(entry), size = suf2_internal_rd32(entry + 4);
        uint64_t end = (uint64_t)start + size;
        if (!size || end > SUF2_ADDRESS_LIMIT || (i && start <= previous_end))
            return SUF2_MANIFEST_INVALID_FORMAT;
        total += size;
        previous_end = end;
    }
    if (total > UINT32_MAX) return SUF2_MANIFEST_INVALID_FORMAT;
    if (suf2_internal_rd32(m + 52) != p->family_id) return SUF2_MANIFEST_WRONG_FAMILY;
    if (p->product_name && memcmp(m + 4, p->product_name, SUF2_PRODUCT_NAME_SIZE))
        return SUF2_MANIFEST_WRONG_PRODUCT;
    if (p->min_security_version && suf2_internal_rd32(m + 48) < *p->min_security_version)
        return SUF2_MANIFEST_VERSION_TOO_OLD;
    const uint8_t *signature = m + length - SUF2_SIGNATURE_SIZE;
    if (suf2_internal_all_zero(signature, 32) || cmp32(signature, k_n_minus_1) > 0 ||
        suf2_internal_all_zero(signature + 32, 32) || cmp32(signature + 32, k_half_n) > 0)
        return SUF2_MANIFEST_INVALID_SIGNATURE;
    uint32_t id = suf2_internal_rd32(m + 16);
    if (!id) return SUF2_MANIFEST_KEY_UNAVAILABLE;
    uint8_t key[SUF2_PUBLIC_KEY_SIZE], hash[SUF2_DIGEST_SIZE];
    suf2_key_result_t lookup = suf2_get_public_key(id, key);
    if (lookup != SUF2_KEY_OK)
        return lookup == SUF2_KEY_BACKEND_FAILED ? SUF2_MANIFEST_BACKEND_FAILED
                                                : SUF2_MANIFEST_KEY_UNAVAILABLE;
    suf2_status_t st = suf2_internal_sha256((const uint8_t *)k_sign_domain, sizeof k_sign_domain,
                                           m, length - SUF2_SIGNATURE_SIZE, hash);
    if (st != SUF2_OK) return SUF2_MANIFEST_BACKEND_FAILED;
    st = suf2_p256_verify(key, hash, signature);
    if (st != SUF2_OK)
        return st == SUF2_E_SIGNATURE ? SUF2_MANIFEST_INVALID_SIGNATURE : SUF2_MANIFEST_BACKEND_FAILED;
    *creator = (const char *)(m + 32);
    *timestamp = m + 24;
    *regions = (const suf2_manifest_region_view_t *)(m + SUF2_MANIFEST_HEADER_SIZE);
    *region_count = count;
    return SUF2_MANIFEST_OK;
}

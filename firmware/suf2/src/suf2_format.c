// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_format.c
 * @brief Manifest parsing and package-format helper implementations.
 */
#include "suf2/suf2.h"

#include <string.h>

#include "suf2_common.h"
#include "suf2_format.h"

const char *suf2_status_name(suf2_status_t status)
{
    switch (status) {
    case SUF2_OK: return "OK";
    case SUF2_E_BLOCK_FORMAT: return "BLOCK_FORMAT";
    case SUF2_E_BLOCK_BOUNDS: return "BLOCK_BOUNDS";
    case SUF2_E_PACKAGE_MISMATCH: return "PACKAGE_MISMATCH";
    case SUF2_E_CONFLICTING_DUPLICATE: return "CONFLICTING_DUPLICATE";
    case SUF2_E_BLOCK_COUNT: return "BLOCK_COUNT";
    case SUF2_E_PADDING: return "PADDING";
    case SUF2_E_SESSION_FAILED: return "SESSION_FAILED";
    case SUF2_E_COVERAGE: return "COVERAGE";
    case SUF2_E_MANIFEST_FORMAT: return "MANIFEST_FORMAT";
    case SUF2_E_POLICY_PRODUCT: return "POLICY_PRODUCT";
    case SUF2_E_POLICY_ADDRESS: return "POLICY_ADDRESS";
    case SUF2_E_POLICY_SIZE: return "POLICY_SIZE";
    case SUF2_E_POLICY_ENCRYPTION_REQUIRED: return "POLICY_ENCRYPTION_REQUIRED";
    case SUF2_E_POLICY_FAMILY: return "POLICY_FAMILY";
    case SUF2_E_UNKNOWN_KEY: return "UNKNOWN_KEY";
    case SUF2_E_SIGNATURE: return "SIGNATURE";
    case SUF2_E_NO_DECRYPTION_KEY: return "NO_DECRYPTION_KEY";
    case SUF2_E_PLAINTEXT_DIGEST: return "PLAINTEXT_DIGEST";
    case SUF2_E_CRYPTO_BACKEND: return "CRYPTO_BACKEND";
    case SUF2_E_GCM_TAG: return "GCM_TAG";
    case SUF2_E_STORAGE: return "STORAGE";
    case SUF2_E_ARGUMENT: return "ARGUMENT";
    }
    return "UNKNOWN";
}

suf2_status_t suf2_package_id(const uint8_t *manifest, uint32_t length, uint8_t id[16])
{
    uint8_t digest[SUF2_DIGEST_SIZE];
    if (!manifest || !id || !length) return SUF2_E_ARGUMENT;
    suf2_status_t st = suf2_internal_sha256(manifest, length, NULL, 0, digest);
    if (st == SUF2_OK) memcpy(id, digest, 16);
    return st;
}

suf2_status_t suf2_internal_hash_range(const suf2_reader_t *reader, uint32_t offset, uint32_t length,
                                       uint8_t digest[SUF2_DIGEST_SIZE])
{
    uint8_t buf[256];
    suf2_sha256_t ctx;
    if (!reader || !reader->read || !digest || offset > UINT32_MAX - length) return SUF2_E_ARGUMENT;
    suf2_status_t st = suf2_sha256_start(&ctx);
    if (st != SUF2_OK) return st;
    for (uint32_t done = 0; done < length && st == SUF2_OK;) {
        uint32_t n = length - done < sizeof buf ? length - done : (uint32_t)sizeof buf;
        st = reader->read(reader->ctx, offset + done, buf, n);
        if (st != SUF2_OK) st = SUF2_E_STORAGE;
        else st = suf2_sha256_update(&ctx, buf, n);
        done += n;
    }
    suf2_status_t fin = suf2_sha256_finish(&ctx, digest);
    return st != SUF2_OK ? st : fin;
}

static bool printable(uint8_t c)
{
    return c >= 0x20 && c <= 0x7e;
}

/* Printable ASCII, then zeros to the end of the field. */
static bool name_ok(const uint8_t *p, size_t size, bool terminated)
{
    size_t i = 0;
    while (i < size && printable(p[i])) i++;
    if (terminated && i == size) return false;
    return suf2_internal_all_zero(p + i, size - i);
}

suf2_status_t suf2_manifest_parse(const uint8_t *m, uint32_t length, suf2_manifest_t *out)
{
    suf2_manifest_t info;
    if (!m) return SUF2_E_ARGUMENT;
    if (length < SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE || length > SUF2_MAX_MANIFEST_SIZE ||
        memcmp(m, "SUF2", 4) != 0)
        return SUF2_E_MANIFEST_FORMAT;
    uint32_t regions = suf2_internal_rd32(m + 20);
    if (regions == 0 || regions > SUF2_MAX_REGIONS ||
        length != SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE * regions)
        return SUF2_E_MANIFEST_FORMAT;
    if (!name_ok(m + 4, SUF2_PRODUCT_NAME_SIZE, false) || !name_ok(m + 32, SUF2_CREATOR_SIZE, true))
        return SUF2_E_MANIFEST_FORMAT;

    memset(&info, 0, sizeof info);
    memcpy(info.product_name, m + 4, SUF2_PRODUCT_NAME_SIZE);
    info.signing_key_id = suf2_internal_rd32(m + 16);
    info.region_count = regions;
    info.timestamp = suf2_internal_rd64(m + 24);
    info.security_version = suf2_internal_rd32(m + 48);
    info.family_id = suf2_internal_rd32(m + 52);
    info.length = length;

    uint64_t total = 0, previous_end = 0;
    for (uint32_t j = 0; j < regions; j++) {
        const uint8_t *e = m + SUF2_MANIFEST_HEADER_SIZE + SUF2_REGION_ENTRY_SIZE * j;
        uint32_t start = suf2_internal_rd32(e), len = suf2_internal_rd32(e + 4);
        uint64_t end = (uint64_t)start + len;
        /* Nonempty, in range, and strictly after the previous region (maximal). */
        if (len == 0 || end > SUF2_ADDRESS_LIMIT || (j > 0 && start <= previous_end))
            return SUF2_E_MANIFEST_FORMAT;
        info.regions[j].start = start;
        info.regions[j].length = len;
        memcpy(info.regions[j].digest, e + 8, SUF2_DIGEST_SIZE);
        total += len;
        previous_end = end;
    }
    if (total > UINT32_MAX) return SUF2_E_MANIFEST_FORMAT;
    info.included_length = (uint32_t)total;
    if (out) *out = info;
    return SUF2_OK;
}


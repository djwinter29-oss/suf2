// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_verify.h
 * @brief Private verification helpers shared by SUF2 implementation units.
 */
#ifndef SUF2_VERIFY_H
#define SUF2_VERIFY_H

#include <stddef.h>
#include <stdint.h>

#include "suf2/suf2.h"
#include "suf2_format.h"

static inline uint32_t suf2_internal_policy_manifest_limit(const suf2_policy_t *policy)
{
    return SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE * policy->max_regions;
}

static inline int suf2_internal_cmp32(const uint8_t *a, const uint8_t *b)
{
    for (size_t i = 0; i < 32; i++) {
        if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
    }
    return 0;
}

suf2_status_t suf2_internal_check_policy_arguments(const suf2_policy_t *policy);
suf2_status_t suf2_internal_hash_range(const suf2_reader_t *reader, uint32_t offset, uint32_t length,
                                       uint8_t digest[SUF2_DIGEST_SIZE]);
suf2_status_t suf2_internal_verify_manifest(const uint8_t *manifest, uint32_t length,
                                            const suf2_policy_t *policy, suf2_manifest_t *info);
suf2_status_t suf2_internal_verify_regions(const suf2_manifest_t *info, const suf2_policy_t *policy,
                                           const suf2_reader_t *image);

#endif

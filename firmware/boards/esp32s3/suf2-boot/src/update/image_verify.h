// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
#pragma once

#include "internal.h"

static inline uint32_t boot_region_start(const boot_manifest_t *manifest, uint32_t index)
{
    return suf2_manifest_region_start(manifest->regions[index]);
}

static inline uint32_t boot_region_length(const boot_manifest_t *manifest, uint32_t index)
{
    return suf2_manifest_region_length(manifest->regions[index]);
}

suf2_status_t boot_internal_check_policy_arguments(const boot_policy_t *, const boot_target_t *);
suf2_status_t boot_internal_hash_range(const boot_reader_t *, uint32_t, uint32_t, uint8_t [SUF2_DIGEST_SIZE]);
suf2_status_t boot_internal_verify_manifest(const uint8_t *, uint32_t, const boot_policy_t *,
                                           const boot_target_t *, boot_manifest_t *);
suf2_status_t boot_internal_verify_regions(const boot_manifest_t *, const boot_target_t *, const boot_reader_t *);
suf2_status_t boot_verify_image(const uint8_t *, uint32_t, const boot_policy_t *,
                               const boot_target_t *, const boot_reader_t *, boot_manifest_t *);
suf2_status_t boot_package_id(const uint8_t *, uint32_t, uint8_t [16]);

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

#include "key_lookup.h"
#include "update_helpers.h"
#include <string.h>

suf2_key_result_t boot_key_public(const boot_policy_t *p, uint32_t id, uint8_t *out)
{
    if (!p || !id || !out || (p->key_count && !p->keys)) return SUF2_KEY_INVALID_ARGUMENT;
    for (size_t i = 0; i < p->key_count; i++) {
        if (p->keys[i].id != id) continue;
        suf2_key_result_t result = boot_validate_public_key(p->keys[i].public_key);
        if (result == SUF2_KEY_OK) memcpy(out, p->keys[i].public_key, SUF2_PUBLIC_KEY_SIZE);
        return result;
    }
    return SUF2_KEY_NOT_FOUND;
}

#ifndef BOOTLOADER_BUILD
static const uint8_t k_info[] = "SUF2-PACKAGE-AEAD-v1";

suf2_key_result_t boot_key_encryption(const boot_policy_t *p, uint32_t id,
                                     const uint8_t *salt, uint8_t *out)
{
    if (!p || !id || !salt || !out || (p->master_key_count && !p->master_keys))
        return SUF2_KEY_INVALID_ARGUMENT;
    for (size_t i = 0; i < p->master_key_count; i++) {
        if (p->master_keys[i].id != id) continue;
        uint8_t derived[SUF2_AES_KEY_SIZE];
        suf2_status_t st = suf2_hkdf_sha256(salt, p->master_keys[i].key, k_info, sizeof k_info - 1u, derived);
        if (st == SUF2_OK) memcpy(out, derived, sizeof derived);
        boot_internal_erase(derived, sizeof derived);
        return st == SUF2_OK ? SUF2_KEY_OK : SUF2_KEY_BACKEND_FAILED;
    }
    return SUF2_KEY_NOT_FOUND;
}

#endif

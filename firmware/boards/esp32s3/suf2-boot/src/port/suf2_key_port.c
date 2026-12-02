// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
#include <string.h>

#include "update/internal.h"
#include "port/suf2_key_port.h"
#include "suf2_keys.h"

#ifndef BOOTLOADER_BUILD
#include "port/suf2_crypto_port.h"
#include "suf2_master_keys.h"
#endif

suf2_key_result_t suf2_get_public_key(uint32_t id, uint8_t *out)
{
    if (!id || !out) return SUF2_KEY_INVALID_ARGUMENT;
#if SUF2_TRUSTED_KEY_COUNT > 0
    for (size_t i = 0; i < SUF2_TRUSTED_KEY_COUNT; i++) {
        if (suf2_trusted_keys[i].id != id) continue;
        memcpy(out, suf2_trusted_keys[i].public_key, SUF2_PUBLIC_KEY_SIZE);
        return SUF2_KEY_OK;
    }
#endif
    return SUF2_KEY_NOT_FOUND;
}

#ifndef BOOTLOADER_BUILD
suf2_key_result_t suf2_get_encryption_key(uint32_t id, const uint8_t *salt, uint8_t *out)
{
    if (!id || !salt || !out) return SUF2_KEY_INVALID_ARGUMENT;
#if SUF2_MASTER_KEY_COUNT > 0
    static const uint8_t info[] = "SUF2-PACKAGE-AEAD-v1";
    for (size_t i = 0; i < SUF2_MASTER_KEY_COUNT; i++) {
        if (suf2_master_keys[i].id != id) continue;
        uint8_t derived[SUF2_AES_KEY_SIZE];
        suf2_status_t status = suf2_hkdf_sha256(salt, suf2_master_keys[i].key,
                                              info, sizeof info - 1u, derived);
        if (status == SUF2_OK) memcpy(out, derived, sizeof derived);
        boot_internal_erase(derived, sizeof derived);
        return status == SUF2_OK ? SUF2_KEY_OK : SUF2_KEY_BACKEND_FAILED;
    }
#endif
    return SUF2_KEY_NOT_FOUND;
}
#endif

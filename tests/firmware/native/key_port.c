// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

#include <string.h>
#include "key_port.h"
#include "port/suf2_key_port.h"
#include "port/suf2_crypto_port.h"

static const native_keys_t *selected;

static void erase(void *data, size_t size)
{
    volatile uint8_t *bytes = data;
    while (size--) *bytes++ = 0;
}

void native_keys_select(const native_keys_t *keys)
{
    selected = keys;
}

void native_keys_clear(native_keys_t *keys)
{
    selected = NULL;
    erase(keys, sizeof *keys);
}

suf2_key_result_t suf2_get_public_key(uint32_t id, uint8_t *out)
{
    if (!selected || !id || !out) return SUF2_KEY_INVALID_ARGUMENT;
    if (id != selected->signing_id) return SUF2_KEY_NOT_FOUND;
    memcpy(out, selected->public_key, SUF2_PUBLIC_KEY_SIZE);
    return SUF2_KEY_OK;
}

suf2_key_result_t suf2_get_encryption_key(uint32_t id, const uint8_t *salt, uint8_t *out)
{
    static const uint8_t info[] = "SUF2-PACKAGE-AEAD-v1";
    if (!selected || !id || !salt || !out) return SUF2_KEY_INVALID_ARGUMENT;
    if (id != selected->master_id) return SUF2_KEY_NOT_FOUND;
    uint8_t derived[SUF2_AES_KEY_SIZE];
    suf2_status_t status = suf2_hkdf_sha256(salt, selected->master_key, info, sizeof info - 1, derived);
    if (status == SUF2_OK) memcpy(out, derived, sizeof derived);
    erase(derived, sizeof derived);
    return status == SUF2_OK ? SUF2_KEY_OK : SUF2_KEY_BACKEND_FAILED;
}

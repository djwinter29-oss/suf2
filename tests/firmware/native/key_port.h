// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

#pragma once

#include "suf2/suf2_types.h"

typedef struct {
    uint32_t signing_id;
    uint8_t public_key[SUF2_PUBLIC_KEY_SIZE];
    uint32_t master_id;
    uint8_t master_key[SUF2_AES_KEY_SIZE];
} native_keys_t;

void native_keys_select(const native_keys_t *keys);
void native_keys_clear(native_keys_t *keys);

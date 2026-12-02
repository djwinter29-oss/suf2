// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
/*
 * Flash regions owned by the loader: the META journal sector and the
 * application slot. See the Black Pill board guide for the layout.
 */
#pragma once

#include <stdint.h>

#include "update/receiver.h"

typedef enum { META_EMPTY, META_PENDING, META_COMMITTED } meta_state_t;

extern const boot_staging_t flash_staging;
boot_reader_t flash_store_app_reader(void);
suf2_status_t flash_store_read_meta(uint8_t manifest[SUF2_MAX_MANIFEST_SIZE], uint32_t *length,
                                    meta_state_t *state);
suf2_status_t flash_store_commit(const uint8_t *manifest, uint32_t length, const boot_policy_t *policy,
                                 const boot_target_t *target);
suf2_status_t flash_store_finish(boot_session_t *session);

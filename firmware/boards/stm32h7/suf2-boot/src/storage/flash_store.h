// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
/*
 * Flash regions owned by the loader: the META journal sector and the
 * application slot. See the STM32H7 README for the layout.
 */
#pragma once

#include <stdint.h>

#include "update/receiver.h"

typedef enum { META_EMPTY, META_PENDING, META_COMMITTED } meta_state_t;

/* Session staging callback: programs the application slot as blocks arrive. */
extern const boot_staging_t flash_staging;

boot_reader_t flash_store_app_reader(void);

/* Reads the META sector. The manifest is copied out for PENDING and COMMITTED. */
suf2_status_t flash_store_read_meta(uint8_t manifest[SUF2_MAX_MANIFEST_SIZE], uint32_t *length,
                                    meta_state_t *state);

/*
 * Boot-verify the programmed slot, journal the manifest and write the commit
 * record. Safe to call again after a power loss: it finishes a PENDING journal.
 */
suf2_status_t flash_store_commit(const uint8_t *manifest, uint32_t length, const boot_policy_t *policy,
                                 const boot_target_t *target);

suf2_status_t flash_store_finish(boot_session_t *session);

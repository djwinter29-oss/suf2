// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
#pragma once

#include "update/image_verify.h"
#ifndef BOOTLOADER_BUILD
#include "update/receiver.h"
#endif

typedef enum { META_EMPTY, META_PENDING, META_COMMITTED } meta_state_t;

boot_reader_t flash_store_app_reader(void);
suf2_status_t flash_store_read_meta(uint8_t [SUF2_MAX_MANIFEST_SIZE], uint32_t *, meta_state_t *);

#ifndef BOOTLOADER_BUILD
/* Reauthenticate installed bytes before finishing a pending journal. */
suf2_status_t flash_store_commit(const uint8_t *, uint32_t, const boot_policy_t *, const boot_target_t *);
/* Verify the complete PSRAM candidate before changing flash; commit eligibility last. */
suf2_status_t flash_store_finish(boot_session_t *);
#endif

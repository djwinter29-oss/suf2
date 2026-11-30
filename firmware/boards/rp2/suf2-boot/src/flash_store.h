/*
 * Flash regions owned by the loader: the META journal sector and the
 * application slot. See firmware/README.md for the layout.
 */
#pragma once

#include <stdint.h>

#include "slot_store.h"

typedef boot_meta_state_t meta_state_t;
#define META_EMPTY BOOT_META_EMPTY
#define META_PENDING BOOT_META_PENDING
#define META_COMMITTED BOOT_META_COMMITTED

/* Session staging callback: programs the application slot as blocks arrive. */
extern boot_staging_t flash_staging;

/* Must succeed before using any storage API. */
suf2_status_t flash_store_init(void);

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

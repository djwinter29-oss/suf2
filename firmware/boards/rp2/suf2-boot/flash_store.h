/*
 * Flash regions owned by the loader: the META journal sector and the
 * application slot. See firmware/README.md for the layout.
 */
#pragma once

#include <stdint.h>

#include "suf2/suf2_store.h"

typedef suf2_meta_state_t meta_state_t;
#define META_EMPTY SUF2_META_EMPTY
#define META_PENDING SUF2_META_PENDING
#define META_COMMITTED SUF2_META_COMMITTED

/* Session staging callback: programs the application slot as blocks arrive. */
extern suf2_staging_t flash_staging;

/* Must succeed before using any storage API. */
suf2_status_t flash_store_init(void);

/* Forget which slot sectors were erased; call with every session reset. */
void flash_store_session_reset(void);

suf2_reader_t flash_store_app_reader(void);

/* Reads the META sector. The manifest is copied out for PENDING and COMMITTED. */
suf2_status_t flash_store_read_meta(uint8_t manifest[SUF2_MAX_MANIFEST_SIZE], uint32_t *length,
                                    meta_state_t *state);

/*
 * Boot-verify the programmed slot, journal the manifest and write the commit
 * record. Safe to call again after a power loss: it finishes a PENDING journal.
 */
suf2_status_t flash_store_commit(const uint8_t *manifest, uint32_t length, const suf2_policy_t *policy);

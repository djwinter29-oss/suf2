// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_region.c
 * @brief Exact-length plaintext hashing with provider lifecycle management.
 */
#include <string.h>

#include "suf2/suf2_region.h"
#include "suf2_common.h"

/** @brief Private bookkeeping; the live provider context is never copied. */
typedef struct {
    uint32_t remaining; /**< Plaintext bytes still required. */
    suf2_status_t status; /**< First retained failure, or SUF2_OK. */
    bool active; /**< Whether provider resources need finalization. */
} region_state_t;

_Static_assert(sizeof(region_state_t) <= sizeof(((suf2_region_t *)0)->state),
               "region bookkeeping exceeds its public storage");

/**
 * @brief Release the provider and publish only a successful requested digest.
 * @param region Active region context.
 * @param state Bookkeeping to mark inactive and persist.
 * @param status Earlier failure, taking precedence over finalization.
 * @param digest Optional successful digest destination.
 * @return The earlier failure or provider finalization result.
 */
static suf2_status_t region_end(suf2_region_t *region, region_state_t *state,
                               suf2_status_t status, uint8_t *digest)
{
    uint8_t calculated[SUF2_DIGEST_SIZE];
    suf2_status_t finished = suf2_sha256_finish(&region->hash, calculated);
    if (status == SUF2_OK) status = finished;
    suf2_internal_erase(&region->hash, sizeof region->hash);
    state->active = false;
    state->status = status;
    memcpy(region->state, state, sizeof *state);
    if (status == SUF2_OK && digest) memcpy(digest, calculated, sizeof calculated);
    suf2_internal_erase(calculated, sizeof calculated);
    return status;
}

/**
 * @brief Initialize a fresh exact-length plaintext hash.
 * @param region Initialized inactive context.
 * @param length Nonzero region length in bytes.
 * @return SUF2_OK, SUF2_E_ARGUMENT, or the provider error.
 */
suf2_status_t suf2_region_init(suf2_region_t *region, uint32_t length)
{
    if (!region || !length) return SUF2_E_ARGUMENT;
    region_state_t state;
    memcpy(&state, region->state, sizeof state);
    if (state.active) return SUF2_E_ARGUMENT;
    suf2_status_t status = suf2_sha256_start(&region->hash);
    state = (region_state_t){.remaining = length, .status = status, .active = status == SUF2_OK};
    if (status != SUF2_OK) suf2_internal_erase(&region->hash, sizeof region->hash);
    memcpy(region->state, &state, sizeof state);
    return status;
}

/**
 * @brief Accumulate plaintext without exceeding the initialized length.
 * @param region Active region context.
 * @param data Plaintext input, or NULL for an empty chunk.
 * @param length Input byte count.
 * @return SUF2_OK, an argument/coverage failure, or the provider error.
 */
suf2_status_t suf2_region_update(suf2_region_t *region, const uint8_t *data, uint32_t length)
{
    if (!region || (!data && length)) return SUF2_E_ARGUMENT;
    region_state_t state;
    memcpy(&state, region->state, sizeof state);
    if (!state.active) return state.status != SUF2_OK ? state.status : SUF2_E_ARGUMENT;
    if (length > state.remaining) return region_end(region, &state, SUF2_E_COVERAGE, NULL);
    if (!length) return SUF2_OK;
    suf2_status_t status = suf2_sha256_update(&region->hash, data, length);
    if (status != SUF2_OK) return region_end(region, &state, status, NULL);
    state.remaining -= length;
    memcpy(region->state, &state, sizeof state);
    return SUF2_OK;
}

/**
 * @brief Finalize exact input or explicitly cancel an active calculation.
 * @param region Active or failed region context.
 * @param digest Successful output destination, or NULL to cancel.
 * @return SUF2_OK, an argument/coverage failure, or the retained/provider error.
 */
suf2_status_t suf2_region_finish(suf2_region_t *region, uint8_t digest[SUF2_DIGEST_SIZE])
{
    if (!region) return SUF2_E_ARGUMENT;
    region_state_t state;
    memcpy(&state, region->state, sizeof state);
    if (!state.active) return state.status != SUF2_OK ? state.status : SUF2_E_ARGUMENT;
    return region_end(region, &state, digest && state.remaining ? SUF2_E_COVERAGE : SUF2_OK, digest);
}

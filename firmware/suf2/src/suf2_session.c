// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_session.c
 * @brief SUF2 block reception, session management and candidate verification.
 */
#include "suf2/suf2.h"

#include <string.h>

#include "suf2/suf2_crypto.h"
#include "suf2_common.h"
#include "suf2_format.h"
#include "suf2_verify.h"

static const char k_aad_domain[] = "SUF2-PACKAGE-BLOCK-AEAD"; /* followed by 0x00 */
static const char k_kdf_info[] = "SUF2-PACKAGE-AEAD-v1";      /* no terminator */

typedef struct {
    suf2_session_config_t cfg;
    uint32_t max_blocks;
    suf2_state_t state;
    suf2_status_t error;
    uint32_t num_blocks;
    uint32_t received;
    uint32_t manifest_blocks;
    uint32_t image_blocks;
    uint64_t image_bytes;
    bool began;
    bool verified;
    uint32_t marker;
    bool key_bound;
    bool key_derived;
    uint32_t master_key_id;
    uint8_t salt[SUF2_SALT_SIZE];
    uint8_t package_key[SUF2_AES_KEY_SIZE];
    uint32_t manifest_length;
    uint32_t manifest_covered;
    uint8_t manifest_cover[(SUF2_MAX_MANIFEST_SIZE + 7u) / 8u];
    uint8_t manifest[SUF2_MAX_MANIFEST_SIZE];
} session_impl_t;

typedef struct {
    uint32_t target;
    uint16_t useful;
    uint8_t type;
    uint8_t reserved;
} block_desc_t;

typedef enum {
    BLOCK_IMAGE = 1,
    BLOCK_MANIFEST,
} block_type_t;

#define SESSION_MARKER 0x53465532u

typedef char session_storage_too_small[
    sizeof(session_impl_t) <= SUF2_SESSION_STORAGE_SIZE ? 1 : -1];
typedef char block_storage_too_small[
    sizeof(block_desc_t) <= sizeof(suf2_block_t) ? 1 : -1];

static void session_load(const suf2_session_t *session, session_impl_t *impl)
{
    memcpy(impl, session->storage, sizeof *impl);
}

static void session_store(suf2_session_t *session, const session_impl_t *impl)
{
    memset(session->storage, 0, sizeof session->storage);
    memcpy(session->storage, impl, sizeof *impl);
}

/* ---- Session ----------------------------------------------------------- */

static bool bit_get(const uint8_t *bits, uint32_t i)
{
    return (bits[i >> 3] >> (i & 7)) & 1u;
}

static void bit_set(uint8_t *bits, uint32_t i)
{
    bits[i >> 3] = (uint8_t)(bits[i >> 3] | (1u << (i & 7)));
}

suf2_status_t suf2_session_init(suf2_session_t *s, const suf2_session_config_t *cfg)
{
    if (!s || !cfg || !cfg->staging || !cfg->staging->write || !cfg->staging->read || !cfg->bitmap ||
        !cfg->fingerprints || !cfg->blocks || suf2_internal_check_policy_arguments(cfg->policy) != SUF2_OK)
        return SUF2_E_ARGUMENT;
    uint32_t by_bitmap = cfg->bitmap_size > UINT32_MAX / 8u ? UINT32_MAX : cfg->bitmap_size * 8u;
    uint32_t by_fingerprints = cfg->fingerprints_size / SUF2_DIGEST_SIZE;
    uint32_t max_blocks = by_bitmap < by_fingerprints ? by_bitmap : by_fingerprints;
    if (max_blocks > cfg->blocks_capacity) max_blocks = cfg->blocks_capacity;
    if (max_blocks < 2) return SUF2_E_ARGUMENT;
    session_impl_t impl = {0};
    impl.cfg = *cfg;
    impl.max_blocks = max_blocks;
    impl.state = SUF2_STATE_IDLE;
    impl.marker = SESSION_MARKER;
    session_store(s, &impl);
    return SUF2_OK;
}

void suf2_session_reset(suf2_session_t *s)
{
    session_impl_t impl;
    session_load(s, &impl);
    suf2_session_config_t cfg = impl.cfg;
    uint32_t max_blocks = impl.max_blocks;
    memset(&impl, 0, sizeof impl);
    impl.cfg = cfg;
    impl.max_blocks = max_blocks;
    impl.state = SUF2_STATE_IDLE;
    impl.marker = SESSION_MARKER;
    session_store(s, &impl);
}

suf2_status_t suf2_session_get_info(const suf2_session_t *s, suf2_session_info_t *info)
{
    session_impl_t impl;
    if (!s || !info) return SUF2_E_ARGUMENT;
    session_load(s, &impl);
    if (impl.marker != SESSION_MARKER) return SUF2_E_ARGUMENT;
    info->state = impl.state;
    info->error = impl.error;
    info->received = impl.received;
    info->num_blocks = impl.num_blocks;
    return SUF2_OK;
}

suf2_status_t suf2_session_get_manifest(const suf2_session_t *s, const uint8_t **manifest,
                                        uint32_t *length)
{
    session_impl_t impl;
    if (!s || !manifest || !length) return SUF2_E_ARGUMENT;
    session_load(s, &impl);
    if (impl.marker != SESSION_MARKER || !impl.verified || impl.state != SUF2_STATE_COMPLETE || !impl.manifest_length ||
        impl.manifest_covered != impl.manifest_length)
        return SUF2_E_ARGUMENT;
    *manifest = s->storage + offsetof(session_impl_t, manifest);
    *length = impl.manifest_length;
    return SUF2_OK;
}

suf2_status_t suf2_session_abort(suf2_session_t *s, suf2_status_t cause)
{
    session_impl_t impl;
    if (!s || cause == SUF2_OK) return SUF2_E_ARGUMENT;
    session_load(s, &impl);
    if (impl.marker != SESSION_MARKER) return SUF2_E_ARGUMENT;
    memset(impl.package_key, 0, sizeof impl.package_key);
    impl.verified = false;
    impl.state = SUF2_STATE_FAILED;
    impl.error = cause;
    session_store(s, &impl);
    return SUF2_OK;
}

/* Section 7.2: K_pkg may go as soon as it is not needed; the markers stay. */
static void erase_key(session_impl_t *s)
{
    memset(s->package_key, 0, sizeof s->package_key);
}

static suf2_sector_result_t fail(session_impl_t *s, suf2_status_t cause, suf2_status_t *status)
{
    erase_key(s);
    s->verified = false;
    s->state = SUF2_STATE_FAILED;
    s->error = cause;
    if (status) *status = cause;
    return SUF2_SECTOR_REJECTED;
}

typedef struct {
    uint32_t target, block_no, num_blocks, useful, key_id;
    const uint8_t *salt, *tag, *content;
    bool encrypted;
    block_type_t type;
} blk_t;

/* Checks that need neither a session nor a manifest (sections 3, 5, 8.1). */
static suf2_status_t check_block(const session_impl_t *s, const uint8_t *b, blk_t *k)
{
    const suf2_policy_t *p = s->cfg.policy;
    if (suf2_internal_rd32(b + 8) != SUF2_BLOCK_FLAGS) return SUF2_E_BLOCK_FORMAT;
    k->useful = suf2_internal_rd32(b + 32);
    if (k->useful < 1 || k->useful > SUF2_MAX_CONTENT) return SUF2_E_BLOCK_FORMAT;
    if (suf2_internal_rd32(b + 16) != 4u * ((SUF2_ENVELOPE_SIZE + k->useful + 3u) / 4u)) return SUF2_E_BLOCK_FORMAT;
    uint32_t flags = suf2_internal_rd32(b + 36);
    if (flags < SUF2_TRANSPORT_IMAGE || flags > SUF2_TRANSPORT_MANIFEST_ENCRYPTED) return SUF2_E_BLOCK_FORMAT;
    k->encrypted = flags & 1u;
    k->type = (flags & 2u) ? BLOCK_MANIFEST : BLOCK_IMAGE;
    k->key_id = suf2_internal_rd32(b + 40);
    k->salt = b + 44;
    k->tag = b + 60;
    k->content = b + SUF2_CONTENT_OFFSET;
    k->target = suf2_internal_rd32(b + 12);
    k->block_no = suf2_internal_rd32(b + 20);
    k->num_blocks = suf2_internal_rd32(b + 24);
    if (!suf2_internal_all_zero(k->content + k->useful, SUF2_BLOCK_SIZE - 4u - SUF2_CONTENT_OFFSET - k->useful))
        return SUF2_E_PADDING;
    if (k->encrypted) {
        if (k->key_id == 0) return SUF2_E_BLOCK_FORMAT;
    } else if (k->key_id != 0 || !suf2_internal_all_zero(k->salt, SUF2_SALT_SIZE) || !suf2_internal_all_zero(k->tag, SUF2_TAG_SIZE)) {
        return SUF2_E_BLOCK_FORMAT;
    }
    if (k->num_blocks < 2 || k->num_blocks > s->max_blocks || k->block_no >= k->num_blocks)
        return SUF2_E_BLOCK_BOUNDS;
    uint64_t end = (uint64_t)k->target + k->useful;
    if (k->type == BLOCK_MANIFEST) {
        if (end > suf2_internal_policy_manifest_limit(p)) return SUF2_E_BLOCK_BOUNDS;
    } else {
        if (end > SUF2_ADDRESS_LIMIT) return SUF2_E_BLOCK_BOUNDS;
        if (k->target < p->execution_base || end > (uint64_t)p->execution_base + p->max_image_size)
            return SUF2_E_POLICY_ADDRESS;
        if (!k->encrypted && p->require_encryption) return SUF2_E_POLICY_ENCRYPTION_REQUIRED;
    }
    if (k->encrypted && p->master_key_count == 0) return SUF2_E_NO_DECRYPTION_KEY;
    return SUF2_OK;
}

/* Section 7.2: bind once, derive once, then authenticate and decrypt one block. */
static suf2_status_t decrypt_block(session_impl_t *s, const uint8_t *b, const blk_t *k, uint8_t *plaintext)
{
    if (!s->key_bound) {
        const suf2_master_key_t *master = NULL;
        for (size_t i = 0; i < s->cfg.policy->master_key_count; i++) {
            if (s->cfg.policy->master_keys[i].id == k->key_id) {
                master = &s->cfg.policy->master_keys[i];
                break;
            }
        }
        if (!master) return SUF2_E_UNKNOWN_KEY;
        s->key_bound = true;
        s->master_key_id = k->key_id;
        memcpy(s->salt, k->salt, SUF2_SALT_SIZE);
        s->key_derived = true; /* set first: a failed derivation is never retried */
        suf2_status_t st = suf2_hkdf_sha256(s->salt, master->key, (const uint8_t *)k_kdf_info,
                                            (uint32_t)(sizeof k_kdf_info - 1u), s->package_key);
        if (st != SUF2_OK) return st;
    }
    if (!s->key_derived) return SUF2_E_CRYPTO_BACKEND;

    uint8_t aad[68], nonce[12] = {0}, output[SUF2_MAX_CONTENT + 16], tail[16];
    memcpy(aad, k_aad_domain, sizeof k_aad_domain);
    suf2_internal_wr32(aad + 24, suf2_internal_rd32(b + 28));
    suf2_internal_wr32(aad + 28, suf2_internal_rd32(b + 36));
    suf2_internal_wr32(aad + 32, k->key_id);
    suf2_internal_wr32(aad + 36, k->num_blocks);
    suf2_internal_wr32(aad + 40, k->block_no);
    suf2_internal_wr32(aad + 44, k->target);
    suf2_internal_wr32(aad + 48, k->useful);
    memcpy(aad + 52, k->salt, SUF2_SALT_SIZE);
    suf2_internal_wr32(nonce, k->block_no);

    suf2_gcm_t gcm;
    suf2_status_t st = suf2_gcm_start(&gcm, s->package_key, nonce, aad, sizeof aad);
    if (st != SUF2_OK) return st;
    uint32_t written = 0, final_written = 0;
    st = suf2_gcm_update(&gcm, k->content, k->useful, output, sizeof output, &written);
    if (st == SUF2_OK && written > k->useful) st = SUF2_E_CRYPTO_BACKEND;
    suf2_status_t finish = suf2_gcm_finish(&gcm, k->tag, tail, &final_written);
    if (st == SUF2_OK) st = finish;
    if (st == SUF2_OK && (final_written > sizeof tail || written + final_written != k->useful))
        st = SUF2_E_CRYPTO_BACKEND;
    if (st == SUF2_OK) {
        memcpy(plaintext, output, written);
        memcpy(plaintext + written, tail, final_written);
    }
    memset(output, 0, sizeof output);
    memset(tail, 0, sizeof tail);
    return st;
}

static bool manifest_range_free(const session_impl_t *s, uint32_t offset, uint32_t len)
{
    for (uint32_t i = offset; i < offset + len; i++) {
        if (bit_get(s->manifest_cover, i)) return false;
    }
    return true;
}

/* Section 6.4: store the exact bytes and, once R is held, fix M within protected limits. */
static suf2_status_t accept_fragment(session_impl_t *s, uint32_t offset, const uint8_t *data, uint32_t len)
{
    memcpy(s->manifest + offset, data, len);
    for (uint32_t i = offset; i < offset + len; i++) bit_set(s->manifest_cover, i);
    s->manifest_covered += len;
    if (s->manifest_length == 0 && bit_get(s->manifest_cover, 20) && bit_get(s->manifest_cover, 21) &&
        bit_get(s->manifest_cover, 22) && bit_get(s->manifest_cover, 23)) {
        uint32_t regions = suf2_internal_rd32(s->manifest + 20);
        if (regions == 0 || regions > s->cfg.policy->max_regions) return SUF2_E_MANIFEST_FORMAT;
        s->manifest_length = SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE * regions;
    }
    if (s->manifest_length) {
        for (uint32_t i = s->manifest_length; i < SUF2_MAX_MANIFEST_SIZE; i++) {
            if (bit_get(s->manifest_cover, i)) return SUF2_E_BLOCK_BOUNDS;
        }
    }
    return SUF2_OK;
}

static suf2_sector_result_t session_write_impl(session_impl_t *s, const uint8_t b[SUF2_BLOCK_SIZE],
                                               suf2_status_t *status)
{
    blk_t k;
    uint8_t fingerprint[SUF2_DIGEST_SIZE];
    /* Section 8.1 classification. */
    if (suf2_internal_rd32(b) != SUF2_MAGIC_START0 || suf2_internal_rd32(b + 4) != SUF2_MAGIC_START1 || suf2_internal_rd32(b + 508) != SUF2_MAGIC_END)
        return SUF2_SECTOR_IGNORED;
    if (!(suf2_internal_rd32(b + 8) & SUF2_UF2_FLAG_FAMILY_ID) || suf2_internal_rd32(b + 28) != s->cfg.policy->family_id)
        return SUF2_SECTOR_IGNORED;
    if (s->state == SUF2_STATE_FAILED) {
        if (status) *status = SUF2_E_SESSION_FAILED;
        return SUF2_SECTOR_REJECTED;
    }
    /* A closed collection ignores new traffic without authenticating it. */
    if (s->state == SUF2_STATE_COMPLETE) return SUF2_SECTOR_IGNORED;

    suf2_status_t st = check_block(s, b, &k);
    if (st != SUF2_OK) return fail(s, st, status);

    if (s->state == SUF2_STATE_IDLE) {
        s->num_blocks = k.num_blocks;
        memset(s->cfg.bitmap, 0, (k.num_blocks + 7u) / 8u);
        s->state = SUF2_STATE_COLLECTING;
    } else if (k.num_blocks != s->num_blocks) {
        return fail(s, SUF2_E_PACKAGE_MISMATCH, status);
    }
    if (k.encrypted && s->key_bound &&
        (k.key_id != s->master_key_id || !suf2_internal_equal_ct(k.salt, s->salt, SUF2_SALT_SIZE)))
        return fail(s, SUF2_E_PACKAGE_MISMATCH, status);

    st = suf2_internal_sha256(b, SUF2_BLOCK_SIZE, NULL, 0, fingerprint);
    if (st != SUF2_OK) return fail(s, st, status);
    uint8_t *stored = s->cfg.fingerprints + (size_t)k.block_no * SUF2_DIGEST_SIZE;
    if (bit_get(s->cfg.bitmap, k.block_no)) {
        if (!suf2_internal_equal_ct(fingerprint, stored, SUF2_DIGEST_SIZE)) return fail(s, SUF2_E_CONFLICTING_DUPLICATE, status);
        return SUF2_SECTOR_DUPLICATE;
    }

    /* Retention checks against what is already held. */
    if (k.type == BLOCK_MANIFEST) {
        if (s->manifest_length && (uint64_t)k.target + k.useful > s->manifest_length)
            return fail(s, SUF2_E_BLOCK_BOUNDS, status);
        if (!manifest_range_free(s, k.target, k.useful)) return fail(s, SUF2_E_COVERAGE, status);
    } else if (s->image_bytes + k.useful > s->cfg.policy->max_image_size) {
        return fail(s, SUF2_E_POLICY_SIZE, status);
    }

    uint8_t plaintext[SUF2_MAX_CONTENT] = {0};
    const uint8_t *data = k.content;
    if (k.encrypted) {
        st = decrypt_block(s, b, &k, plaintext);
        data = plaintext;
    }
    if (st == SUF2_OK && k.type == BLOCK_IMAGE) {
        const suf2_staging_t *stg = s->cfg.staging;
        if (!s->began) {
            s->began = true;
            if (stg->begin) st = stg->begin(stg->ctx);
        }
        if (st == SUF2_OK && stg->write(stg->ctx, k.target - s->cfg.policy->execution_base, data, k.useful) != SUF2_OK)
            st = SUF2_E_STORAGE;
    } else if (st == SUF2_OK) {
        st = accept_fragment(s, k.target, data, k.useful);
    }
    memset(plaintext, 0, sizeof plaintext);
    if (st != SUF2_OK) return fail(s, st, status);

    memcpy(stored, fingerprint, SUF2_DIGEST_SIZE);
    bit_set(s->cfg.bitmap, k.block_no);
    block_desc_t descriptor = {.target = k.target, .useful = (uint16_t)k.useful, .type = (uint8_t)k.type};
    memcpy(&s->cfg.blocks[k.block_no], &descriptor, sizeof descriptor);
    if (k.type == BLOCK_IMAGE) {
        s->image_blocks++;
        s->image_bytes += k.useful;
    } else {
        s->manifest_blocks++;
    }
    s->received++;
    if (s->received == s->num_blocks) {
        s->state = SUF2_STATE_COMPLETE;
        erase_key(s);
    }
    return SUF2_SECTOR_STAGED;
}
    
suf2_sector_result_t suf2_session_write(suf2_session_t *s, const uint8_t b[SUF2_BLOCK_SIZE],
                                        suf2_status_t *status)
{
    session_impl_t impl;
    if (status) *status = SUF2_OK;
    if (!s || !b) {
        if (status) *status = SUF2_E_ARGUMENT;
        return SUF2_SECTOR_REJECTED;
    }
    session_load(s, &impl);
    if (impl.marker != SESSION_MARKER) {
        if (status) *status = SUF2_E_ARGUMENT;
        return SUF2_SECTOR_REJECTED;
    }
    suf2_sector_result_t result = session_write_impl(&impl, b, status);
    session_store(s, &impl);
    return result;
}

static suf2_status_t staged_read(void *ctx, uint32_t offset, uint8_t *buf, uint32_t len)
{
    const suf2_session_t *s = (const suf2_session_t *)ctx;
    session_impl_t impl;
    if (!s || !buf) return SUF2_E_ARGUMENT;
    session_load(s, &impl);
    if (impl.marker != SESSION_MARKER || !impl.cfg.staging || !impl.cfg.staging->read)
        return SUF2_E_ARGUMENT;
    return impl.cfg.staging->read(impl.cfg.staging->ctx, offset, buf, len);
}

suf2_reader_t suf2_session_staged_image(const suf2_session_t *s)
{
    suf2_reader_t r = {(void *)s, staged_read};
    return r;
}

/* ---- Candidate verification (section 9.1) ------------------------------ */

/*
 * Image blocks in blockNo order must tile the signed regions exactly: the first
 * starts at S_0, each follows the previous one without overlap and stays inside
 * one region, and every region ends exactly at its signed length.
 */
static suf2_status_t check_image_map(const session_impl_t *s, const suf2_manifest_t *info)
{
    uint32_t j = 0;
    uint64_t cursor = info->regions[0].start;
    for (uint32_t b = 0; b < s->num_blocks; b++) {
        block_desc_t d;
        memcpy(&d, &s->cfg.blocks[b], sizeof d);
        if (d.type != BLOCK_IMAGE) continue;
        uint64_t end_j = (uint64_t)info->regions[j].start + info->regions[j].length;
        if (cursor == end_j) {
            if (++j == info->region_count) return SUF2_E_COVERAGE;
            cursor = info->regions[j].start;
            end_j = (uint64_t)info->regions[j].start + info->regions[j].length;
        }
        if (d.target != cursor || cursor + d.useful > end_j) return SUF2_E_COVERAGE;
        cursor += d.useful;
    }
    if (j + 1 != info->region_count || cursor != (uint64_t)info->regions[j].start + info->regions[j].length)
        return SUF2_E_COVERAGE;
    return SUF2_OK;
}

static suf2_status_t verify_candidate(const session_impl_t *s, const suf2_session_t *handle,
                                     const suf2_policy_t *p)
{
    suf2_manifest_t info;
    if (s->manifest_blocks == 0 || s->image_blocks == 0) return SUF2_E_BLOCK_COUNT;
    if (s->manifest_length == 0 || s->manifest_covered != s->manifest_length) return SUF2_E_COVERAGE;
    suf2_status_t st = suf2_internal_verify_manifest(s->manifest, s->manifest_length, p, &info);
    if (st != SUF2_OK) return st;
    /* F <= M <= 432 F and R <= N <= L <= 432 N, in wide arithmetic. */
    if (s->manifest_length < s->manifest_blocks ||
        s->manifest_length > (uint64_t)SUF2_MAX_CONTENT * s->manifest_blocks ||
        info.region_count > s->image_blocks || s->image_blocks > info.included_length ||
        info.included_length > (uint64_t)SUF2_MAX_CONTENT * s->image_blocks || s->image_bytes != info.included_length)
        return SUF2_E_BLOCK_COUNT;
    st = check_image_map(s, &info);
    if (st != SUF2_OK) return st;
    suf2_reader_t staged = suf2_session_staged_image(handle);
    return suf2_internal_verify_regions(&info, p, &staged);
}

suf2_status_t suf2_verify_candidate(suf2_session_t *s, const suf2_policy_t *p)
{
    session_impl_t impl;
    if (!s || !p) return SUF2_E_ARGUMENT;
    session_load(s, &impl);
    if (impl.marker != SESSION_MARKER || impl.state != SUF2_STATE_COMPLETE) return SUF2_E_ARGUMENT;
    suf2_status_t st = verify_candidate(&impl, s, p);
    if (st != SUF2_OK) {
        impl.state = SUF2_STATE_FAILED;
        impl.error = st;
        impl.verified = false;
    } else {
        impl.verified = true;
    }
    session_store(s, &impl);
    return st;
}

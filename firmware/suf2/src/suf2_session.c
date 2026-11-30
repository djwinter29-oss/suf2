// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_session.c
 * @brief Transport-block validation, package binding, and authenticated decryption.
 *
 * The bootloader owns collection, duplicate detection, image authorization,
 * and installation. This module retains only package crypto state.
 * See the [cryptographic construction](../../../docs/spec/suf2-specification.md#7-cryptographic-construction).
 */
#include "suf2/suf2_session.h"
#include "suf2/suf2_key_port.h"
#include "suf2_common.h"
#include "suf2_format.h"

#include <string.h>

/** @brief Block-AAD domain separator, including its terminating NUL byte. */
static const char k_aad_domain[] = "SUF2-PACKAGE-BLOCK-AEAD";

/** @brief Private crypto state copied into and out of caller-owned opaque storage. */
typedef struct {
    uint8_t key[SUF2_AES_KEY_SIZE]; /**< Derived package key; erased on rejection or clear. */
    uint8_t salt[SUF2_SALT_SIZE]; /**< Salt bound by the first encrypted block. */
    uint32_t key_id; /**< Encryption-key identifier bound with the salt. */
    uint32_t family; /**< Family bound by a validated transport header. */
    uint32_t count; /**< Bound declared block count; zero before header binding. */
    bool bound; /**< Key derivation has been attempted for the bound identifier and salt. */
    bool failed; /**< Matching-input failure latch, retained until the session is cleared. */
} crypto_session_t;

_Static_assert(sizeof(crypto_session_t) <= SUF2_PACKAGE_CRYPTO_SESSION_STORAGE_SIZE,
               "package crypto state exceeds public storage");

/**
 * @brief Erase package crypto storage and reset its binding and failure latch.
 * @param session Caller-owned crypto state; NULL is accepted as a no-op.
 *
 * The caller clears the state when a collection ends or fails, before using it
 * for a new package. This does not reset bootloader-owned collection state.
 */
void suf2_package_crypto_session_clear(suf2_package_crypto_session_t *session)
{
    if (session) suf2_internal_erase(session->storage, sizeof session->storage);
}

/**
 * @brief Authenticate and decrypt one previously validated encrypted block.
 * @param s Mutable private package state loaded by the block processor.
 * @param b Complete transport block with a validated header and padding.
 * @param useful Validated content length in bytes, at most SUF2_BLOCK_PLAINTEXT_MAX.
 * @param plaintext Destination with room for @p useful bytes; written only on success.
 * @return SUF2_SESSION_PROCESS_READY on successful authentication, or a package,
 *         key-lookup, tag, or crypto-backend failure result.
 *
 * Binds the first key identifier and salt before attempting derivation, so a
 * failed derivation is not retried. Temporary plaintext is erased on every
 * crypto-backend path. The enclosing processor latches failures and erases the
 * retained package key.
 */
static suf2_session_result_t decrypt(crypto_session_t *s, const uint8_t *b,
                                     uint32_t useful, uint8_t *plaintext)
{
    uint32_t id = suf2_internal_rd32(b + 40);
    if (s->bound) {
        if (id != s->key_id || !suf2_internal_equal_ct(b + 44, s->salt, sizeof s->salt))
            return SUF2_SESSION_PACKAGE_MISMATCH;
    } else {
        s->bound = true; /* Bind before lookup: a failed derivation is never retried. */
        s->key_id = id;
        memcpy(s->salt, b + 44, sizeof s->salt);
        suf2_key_result_t key = suf2_get_encryption_key(id, s->salt, s->key);
        if (key != SUF2_KEY_OK)
            return key == SUF2_KEY_BACKEND_FAILED ? SUF2_SESSION_BACKEND_FAILED
                                                  : SUF2_SESSION_KEY_UNAVAILABLE;
    }

    uint8_t aad[68], nonce[12] = {0}, output[SUF2_BLOCK_PLAINTEXT_MAX + 16], tail[16];
    memcpy(aad, k_aad_domain, sizeof k_aad_domain);
    memcpy(aad + 24, b + 28, 4);
    memcpy(aad + 28, b + 36, 8);
    memcpy(aad + 36, b + 24, 4);
    memcpy(aad + 40, b + 20, 4);
    memcpy(aad + 44, b + 12, 4);
    memcpy(aad + 48, b + 32, 4);
    memcpy(aad + 52, b + 44, SUF2_SALT_SIZE);
    memcpy(nonce, b + 20, 4);

    suf2_gcm_t gcm;
    suf2_status_t st = suf2_gcm_start(&gcm, s->key, nonce, aad, sizeof aad);
    uint32_t written = 0, final = 0;
    if (st == SUF2_OK) {
        st = suf2_gcm_update(&gcm, b + SUF2_CONTENT_OFFSET, useful, output, sizeof output, &written);
        if (st == SUF2_OK && written > useful) st = SUF2_E_CRYPTO_BACKEND;
        suf2_status_t finish = suf2_gcm_finish(&gcm, b + 60, tail, &final);
        if (st == SUF2_OK) st = finish;
        if (st == SUF2_OK && (final > sizeof tail || written + final != useful))
            st = SUF2_E_CRYPTO_BACKEND;
        if (st == SUF2_OK) {
            memcpy(plaintext, output, written);
            memcpy(plaintext + written, tail, final);
        }
    }
    suf2_internal_erase(&gcm, sizeof gcm);
    suf2_internal_erase(output, sizeof output);
    suf2_internal_erase(tail, sizeof tail);
    return st == SUF2_OK ? SUF2_SESSION_PROCESS_READY :
           st == SUF2_E_GCM_TAG ? SUF2_SESSION_INVALID_TAG : SUF2_SESSION_BACKEND_FAILED;
}

/**
 * @brief Validate one transport block and publish its authenticated or plaintext content.
 * @param session Caller-owned crypto state, initially zeroed or cleared.
 * @param policy Trusted limits and family selection, unchanged throughout a package.
 * @param packet Readable SUF2_BLOCK_SIZE-byte input block.
 * @param plaintext Destination with capacity SUF2_BLOCK_PLAINTEXT_MAX bytes.
 * @param metadata Receives the content kind, location, length, and block identity.
 * @return SUF2_SESSION_PROCESS_READY when outputs are available,
 *         SUF2_SESSION_PROCESS_IGNORED for foreign traffic, or a specific failure result.
 *
 * All pointers are required. The caller keeps input, outputs, and crypto state
 * non-overlapping and serializes calls using the same state.
 * Outputs are changed only on PROCESS_READY. Invalid arguments and foreign
 * traffic leave crypto state unchanged; rejected matching traffic latches
 * failure and erases the key until the caller clears the state.
 *
 * Plaintext blocks are not authenticated here. Manifest authentication, image
 * coverage and digest checks, and destination authorization remain separate.
 */
suf2_session_result_t suf2_session_process(suf2_package_crypto_session_t *session,
                                          const suf2_block_policy_t *policy,
                                          const uint8_t *packet, uint8_t *plaintext,
                                          suf2_block_metadata_t *metadata)
{
    if (!session || !policy || !packet || !plaintext || !metadata ||
        policy->max_blocks < 2 ||
        policy->max_manifest_size < SUF2_MANIFEST_FIXED_SIZE + SUF2_REGION_ENTRY_SIZE ||
        policy->max_manifest_size > SUF2_MAX_MANIFEST_SIZE ||
        !policy->image_capacity || policy->image_capacity > SUF2_BLOCK_PLAINTEXT_MAX ||
        !policy->manifest_capacity || policy->manifest_capacity > SUF2_BLOCK_PLAINTEXT_MAX)
        return SUF2_SESSION_INVALID_ARGUMENT;
    if (suf2_internal_rd32(packet) != SUF2_MAGIC_START0 ||
        suf2_internal_rd32(packet + 4) != SUF2_MAGIC_START1 ||
        suf2_internal_rd32(packet + 508) != SUF2_MAGIC_END ||
        !(suf2_internal_rd32(packet + 8) & SUF2_UF2_FLAG_FAMILY_ID) ||
        suf2_internal_rd32(packet + 28) != policy->family_id)
        return SUF2_SESSION_PROCESS_IGNORED;

    crypto_session_t state;
    memcpy(&state, session->storage, sizeof state);
    suf2_session_result_t result = SUF2_SESSION_INVALID_FORMAT;
    if (state.failed) {
        suf2_internal_erase(&state, sizeof state);
        return SUF2_SESSION_FAILED;
    }
    uint32_t flags = suf2_internal_rd32(packet + 36);
    uint32_t useful = suf2_internal_rd32(packet + 32);
    uint32_t count = suf2_internal_rd32(packet + 24);
    uint32_t number = suf2_internal_rd32(packet + 20);
    uint32_t address = suf2_internal_rd32(packet + 12);
    bool encrypted = (flags & 1u) != 0;
    bool manifest = (flags & 2u) != 0;
    if (suf2_internal_rd32(packet + 8) != SUF2_BLOCK_FLAGS ||
        flags < SUF2_TRANSPORT_IMAGE || flags > SUF2_TRANSPORT_MANIFEST_ENCRYPTED ||
        useful < 1 || useful > SUF2_BLOCK_PLAINTEXT_MAX ||
        suf2_internal_rd32(packet + 16) != 4u * ((SUF2_ENVELOPE_SIZE + useful + 3u) / 4u))
        goto done;
    if (!suf2_internal_all_zero(packet + SUF2_CONTENT_OFFSET + useful,
                               508u - SUF2_CONTENT_OFFSET - useful)) {
        result = SUF2_SESSION_INVALID_PADDING;
        goto done;
    }
    if (encrypted ? suf2_internal_rd32(packet + 40) == 0 :
        !suf2_internal_all_zero(packet + 40, 4u + SUF2_SALT_SIZE + SUF2_TAG_SIZE))
        goto done;
    if (count < 2 || count > policy->max_blocks || number >= count ||
        useful > (manifest ? policy->manifest_capacity : policy->image_capacity) ||
        (uint64_t)address + useful > (manifest ? policy->max_manifest_size : SUF2_ADDRESS_LIMIT)) {
        result = SUF2_SESSION_OUT_OF_BOUNDS;
        goto done;
    }
    if (!manifest && !encrypted && policy->require_encryption) {
        result = SUF2_SESSION_ENCRYPTION_REQUIRED;
        goto done;
    }
    if (state.count && (state.count != count || state.family != policy->family_id)) {
        result = SUF2_SESSION_PACKAGE_MISMATCH;
        goto done;
    }
    state.count = count;
    state.family = policy->family_id;
    result = encrypted ? decrypt(&state, packet, useful, plaintext) : SUF2_SESSION_PROCESS_READY;
    if (result == SUF2_SESSION_PROCESS_READY) {
        if (!encrypted) memcpy(plaintext, packet + SUF2_CONTENT_OFFSET, useful);
        suf2_block_metadata_t output = {
            .kind = manifest ? SUF2_BLOCK_KIND_MANIFEST : SUF2_BLOCK_KIND_IMAGE,
            .block_no = number, .num_blocks = count,
            .plaintext_length = useful, .encrypted = encrypted,
        };
        if (manifest) output.location.manifest_offset = address;
        else output.location.image_address = address;
        *metadata = output;
    }
done:
    if (result != SUF2_SESSION_PROCESS_READY) {
        state.failed = true;
        suf2_internal_erase(state.key, sizeof state.key);
    }
    memcpy(session->storage, &state, sizeof state);
    suf2_internal_erase(&state, sizeof state);
    return result;
}

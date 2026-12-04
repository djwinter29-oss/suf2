// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_crypto_port.h
 * @brief Cryptographic backend contract for the SUF2 core.
 *
 * The portable core declares but does not implement these operations.
 * Integrations must provide a backend using an established cryptographic
 * library or platform service; do not implement custom primitives.
 *
 * Include this header in crypto/key adapters, not application code. The core
 * and provider tests also include it directly.
 *
 * Context-size macros affect public structure layout and must match across
 * the core, backend, and all consumers. The standard @c suf2_core target
 * requires SHA-256, P-256, GCM, and key-port symbols. HKDF is needed only by
 * key-port adapters that use it. Feature-excluded builds may omit only the
 * symbols required solely by the excluded feature.
 */
#ifndef SUF2_SUF2_CRYPTO_PORT_H
#define SUF2_SUF2_CRYPTO_PORT_H

#include <stdint.h>

#include "suf2/suf2_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Caller-owned opaque context for incremental AES-256-GCM decryption.
 *
 * The provider context must fit this storage and meet its alignment
 * requirements. Only the backend may access the bytes.
 */
typedef struct suf2_gcm {
    union {
        uint64_t align; /**< Alignment provided to the backend context. */
        uint8_t bytes[SUF2_GCM_CTX_SIZE]; /**< Private backend context storage. */
    } u; /**< Opaque aligned storage. */
} suf2_gcm_t;

/**
 * @brief Start a SHA-256 calculation.
 * @param ctx Caller-owned context.
 * @return SUF2_OK, or SUF2_E_CRYPTO_BACKEND if initialization fails.
 *
 * On success, call @ref suf2_sha256_update as needed, then
 * @ref suf2_sha256_finish. On failure, release partial resources; the caller
 * will not finish the context. The context need not be zeroed first.
 */
suf2_status_t suf2_sha256_start(suf2_sha256_t *ctx);

/**
 * @brief Add bytes to an active SHA-256 calculation.
 * @param ctx Context initialized by @ref suf2_sha256_start.
 * @param data Input bytes.
 * @param len Number of bytes.
 * @return SUF2_OK, or SUF2_E_CRYPTO_BACKEND on provider failure.
 *
 * Updates may use any chunking, but order matters. Call
 * @ref suf2_sha256_finish once even after failure to release resources; cleanup
 * must not replace the original error.
 */
suf2_status_t suf2_sha256_update(suf2_sha256_t *ctx, const uint8_t *data, uint32_t len);

/**
 * @brief Finish a SHA-256 calculation and write its digest.
 * @param ctx Active context initialized by @ref suf2_sha256_start.
 * @param digest Output buffer for @ref SUF2_DIGEST_SIZE bytes.
 * @return SUF2_OK, or SUF2_E_CRYPTO_BACKEND on provider failure.
 *
 * Release provider resources on every return. Start a new calculation before
 * reusing the context.
 */
suf2_status_t suf2_sha256_finish(suf2_sha256_t *ctx, uint8_t digest[SUF2_DIGEST_SIZE]);

/**
 * @brief Verify a raw ECDSA signature over a SHA-256 digest.
 * @param public_key Uncompressed P-256 point, @ref SUF2_PUBLIC_KEY_SIZE bytes.
 * @param hash Message digest, @ref SUF2_DIGEST_SIZE bytes.
 * @param signature Raw @c r @c || @c s scalars, @ref SUF2_SIGNATURE_SIZE bytes.
 * @return SUF2_OK if valid, SUF2_E_SIGNATURE on mismatch, or
 *         SUF2_E_CRYPTO_BACKEND for an invalid key or provider failure.
 *
 * The core checks scalar ranges and low-S before calling this function. The
 * backend must validate the public key and verify the supplied digest.
 */
suf2_status_t suf2_p256_verify(const uint8_t public_key[SUF2_PUBLIC_KEY_SIZE],
                               const uint8_t hash[SUF2_DIGEST_SIZE],
                               const uint8_t signature[SUF2_SIGNATURE_SIZE]);

/**
 * @brief Derive one AES-256 key with RFC 5869 HKDF-SHA-256.
 * @param salt HKDF salt, @ref SUF2_SALT_SIZE bytes.
 * @param ikm Input keying material, @ref SUF2_AES_KEY_SIZE bytes.
 * @param info Context string; NULL is allowed only when @p info_len is zero.
 * @param info_len Number of bytes in @p info.
 * @param out Output buffer for @ref SUF2_AES_KEY_SIZE bytes.
 * @return SUF2_OK, or SUF2_E_CRYPTO_BACKEND if derivation fails.
 *
 * Implement RFC 5869 Extract and Expand and produce one output block.
 * Key-port adapters may use this helper to implement
 * @ref suf2_get_encryption_key; the core does not call it directly. When
 * @p info_len is nonzero, @p info must reference that many bytes.
 */
suf2_status_t suf2_hkdf_sha256(const uint8_t salt[SUF2_SALT_SIZE], const uint8_t ikm[SUF2_AES_KEY_SIZE],
                               const uint8_t *info, uint32_t info_len, uint8_t out[SUF2_AES_KEY_SIZE]);

/**
 * @brief Start AES-256-GCM decryption.
 * @param ctx Caller-owned GCM context.
 * @param key AES-256 key, @ref SUF2_AES_KEY_SIZE bytes.
 * @param nonce GCM nonce, 12 bytes.
 * @param aad Additional authenticated data; not decrypted.
 * @param aad_len Number of AAD bytes.
 * @return SUF2_OK, or SUF2_E_CRYPTO_BACKEND if initialization fails.
 *
 * On success, call @ref suf2_gcm_update as needed, then
 * @ref suf2_gcm_finish. On failure, release partial resources; the caller
 * will not finish the context. The context need not be zeroed first.
 */
suf2_status_t suf2_gcm_start(suf2_gcm_t *ctx, const uint8_t key[SUF2_AES_KEY_SIZE],
                             const uint8_t nonce[12], const uint8_t *aad, uint32_t aad_len);

/**
 * @brief Decrypt the next ciphertext chunk.
 * @param ctx Active context initialized by @ref suf2_gcm_start.
 * @param input Ciphertext bytes.
 * @param len Number of input bytes.
 * @param output Destination for plaintext.
 * @param capacity Output capacity; at least @p len + 15 bytes, representable
 *        as @c uint32_t.
 * @param written Required output for the number of bytes produced.
 * @return SUF2_OK, or SUF2_E_CRYPTO_BACKEND for insufficient capacity or
 *         provider failure.
 *
 * The provider may buffer up to 15 bytes, so @p written may be less than
 * @p len. Output is unauthenticated until @ref suf2_gcm_finish succeeds and
 * must not be used earlier. After failure, finish once for cleanup, discard
 * all output, and retain the original error.
 */
suf2_status_t suf2_gcm_update(suf2_gcm_t *ctx, const uint8_t *input, uint32_t len,
                              uint8_t *output, uint32_t capacity, uint32_t *written);

/**
 * @brief Verify the GCM tag and return any remaining plaintext.
 * @param ctx Active context initialized by @ref suf2_gcm_start.
 * @param tag Expected authentication tag, @ref SUF2_TAG_SIZE bytes.
 * @param output Destination with capacity for @ref SUF2_TAG_SIZE bytes.
 * @param written Required output for the number of final bytes produced.
 * @return SUF2_OK on authentication success, SUF2_E_GCM_TAG on mismatch, or
 *         SUF2_E_CRYPTO_BACKEND on provider failure.
 *
 * Release the context on every return. On failure, discard all plaintext from
 * the operation.
 */
suf2_status_t suf2_gcm_finish(suf2_gcm_t *ctx, const uint8_t tag[16], uint8_t output[16],
                              uint32_t *written);


#ifdef __cplusplus
}
#endif

#endif

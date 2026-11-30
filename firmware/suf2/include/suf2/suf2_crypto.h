// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_crypto.h
 * @brief Cryptographic backend contract used by the SUF2 core.
 *
 * Porting contract used by the SUF2 core. The firmware integration must link
 * one implementation of these functions. The RP2 board example supplies an
 * Mbed TLS implementation in firmware/boards/rp2/suf2-boot/port, also reused by
 * the ESP32-S3 recovery app. Its second-stage bootloader supplies ROM SHA and
 * micro-ecc verification. Platforms may replace the backend without changing
 * this interface.
 */
#ifndef SUF2_SUF2_CRYPTO_H
#define SUF2_SUF2_CRYPTO_H

#include <stdint.h>

#include "suf2/suf2_types.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef SUF2_SHA256_CTX_SIZE
/** @brief Storage capacity, in bytes, reserved for the selected SHA-256 backend context. */
#define SUF2_SHA256_CTX_SIZE 128u
#endif

/**
 * @brief Caller-owned opaque context for incremental SHA-256.
 *
 * A backend context must fit in this storage and satisfy its alignment. Do not
 * inspect or modify the bytes directly.
 */
typedef struct {
    union {
        uint64_t align; /**< Alignment provided to the backend context. */
        uint8_t bytes[SUF2_SHA256_CTX_SIZE]; /**< Private backend context storage. */
    } u; /**< Opaque aligned storage. */
} suf2_sha256_t;

#ifndef SUF2_GCM_CTX_SIZE
/** @brief Storage capacity, in bytes, reserved for the selected AES-GCM backend context. */
#define SUF2_GCM_CTX_SIZE 512u
#endif

/**
 * @brief Caller-owned opaque context for incremental AES-256-GCM decryption.
 *
 * A backend context must fit in this storage and satisfy its alignment. Do not
 * inspect or modify the bytes directly.
 */
typedef struct suf2_gcm {
    union {
        uint64_t align; /**< Alignment provided to the backend context. */
        uint8_t bytes[SUF2_GCM_CTX_SIZE]; /**< Private backend context storage. */
    } u; /**< Opaque aligned storage. */
} suf2_gcm_t;

/**
 * @brief Start a new SHA-256 calculation.
 * @param ctx Caller-owned context to initialize.
 * @return SUF2_OK on success, or SUF2_E_CRYPTO_BACKEND if the provider cannot
 *         initialize its hash context.
 *
 * Must succeed before calling @ref suf2_sha256_update or
 * @ref suf2_sha256_finish on this context.
 */
suf2_status_t suf2_sha256_start(suf2_sha256_t *ctx);

/**
 * @brief Add bytes to an active SHA-256 calculation.
 * @param ctx Context initialized by @ref suf2_sha256_start and not yet finished.
 * @param data Input bytes to hash.
 * @param len Number of bytes to add.
 * @return SUF2_OK on success, or SUF2_E_CRYPTO_BACKEND on provider failure.
 *
 * Calls may split the input into any number of chunks; their order is
 * significant.
 */
suf2_status_t suf2_sha256_update(suf2_sha256_t *ctx, const uint8_t *data, uint32_t len);

/**
 * @brief Finish SHA-256, write the digest, and release provider resources.
 * @param ctx Active context initialized by @ref suf2_sha256_start.
 * @param digest Destination for exactly @ref SUF2_DIGEST_SIZE bytes.
 * @return SUF2_OK on success, or SUF2_E_CRYPTO_BACKEND on provider failure.
 *
 * Releases the context on success and failure. Do not use the context again
 * without starting a new calculation.
 */
suf2_status_t suf2_sha256_finish(suf2_sha256_t *ctx, uint8_t digest[SUF2_DIGEST_SIZE]);

/**
 * @brief Verify a raw ECDSA signature over a precomputed SHA-256 digest.
 * @param public_key Uncompressed P-256 point, exactly
 *        @ref SUF2_PUBLIC_KEY_SIZE bytes.
 * @param hash SHA-256 digest of the signed message, exactly
 *        @ref SUF2_DIGEST_SIZE bytes; this is not the original message.
 * @param signature Raw `r || s` scalars, exactly @ref SUF2_SIGNATURE_SIZE bytes.
 * @return SUF2_OK for a valid signature, SUF2_E_SIGNATURE for a signature
 *         mismatch, or SUF2_E_CRYPTO_BACKEND for an invalid public key or
 *         provider failure.
 *
 * The core validates signature scalar ranges and the low-S rule before calling
 * this function. The backend must still validate the public key and verify the
 * supplied digest.
 */
suf2_status_t suf2_p256_verify(const uint8_t public_key[SUF2_PUBLIC_KEY_SIZE],
                               const uint8_t hash[SUF2_DIGEST_SIZE],
                               const uint8_t signature[SUF2_SIGNATURE_SIZE]);

/**
 * @brief Derive one AES-256 key using RFC 5869 HKDF-SHA-256.
 * @param salt HKDF salt, exactly @ref SUF2_SALT_SIZE bytes.
 * @param ikm Input keying material, exactly @ref SUF2_AES_KEY_SIZE bytes.
 * @param info Application-specific context string; may be NULL only when
 *        @p info_len is zero.
 * @param info_len Number of bytes in @p info.
 * @param out Destination for exactly @ref SUF2_AES_KEY_SIZE derived bytes.
 * @return SUF2_OK on success, or SUF2_E_CRYPTO_BACKEND if derivation fails.
 *
 * Implements both Extract and Expand and produces one 32-byte output block.
 * The receiver invokes it at most once per encrypted session. SUF2 core builds
 * that do not link encrypted-block reception need not provide this backend
 * operation. When @p info_len is nonzero, @p info must point to at least that
 * many bytes.
 */
suf2_status_t suf2_hkdf_sha256(const uint8_t salt[SUF2_SALT_SIZE], const uint8_t ikm[SUF2_AES_KEY_SIZE],
                               const uint8_t *info, uint32_t info_len, uint8_t out[SUF2_AES_KEY_SIZE]);

/**
 * @brief Start AES-256-GCM decryption with the supplied nonce and AAD.
 * @param ctx Caller-owned GCM context to initialize.
 * @param key AES-256 key, exactly @ref SUF2_AES_KEY_SIZE bytes.
 * @param nonce GCM nonce, exactly 12 bytes.
 * @param aad Additional authenticated data; not decrypted.
 * @param aad_len Number of AAD bytes.
 * @return SUF2_OK on success, or SUF2_E_CRYPTO_BACKEND if the provider cannot
 *         initialize the operation.
 *
 * Must succeed before calling @ref suf2_gcm_update or
 * @ref suf2_gcm_finish on this context.
 */
suf2_status_t suf2_gcm_start(suf2_gcm_t *ctx, const uint8_t key[SUF2_AES_KEY_SIZE],
                             const uint8_t nonce[12], const uint8_t *aad, uint32_t aad_len);

/**
 * @brief Decrypt the next ciphertext chunk in an active GCM operation.
 * @param ctx Context initialized by @ref suf2_gcm_start and not yet finished.
 * @param input Ciphertext bytes to decrypt.
 * @param len Number of input bytes.
 * @param output Destination for produced plaintext.
 * @param capacity Available bytes at @p output; provide at least @p len + 15
 *        bytes, with the size calculation representable as `uint32_t`.
 * @param written Required output pointer; receives the number of plaintext
 *        bytes produced.
 * @return SUF2_OK on success, or SUF2_E_CRYPTO_BACKEND for invalid capacity
 *         or provider failure.
 *
 * The provider may buffer up to 15 bytes, so @p written may be less than
 * @p len. Produced bytes are unauthenticated until @ref suf2_gcm_finish
 * succeeds; callers must not use them earlier.
 */
suf2_status_t suf2_gcm_update(suf2_gcm_t *ctx, const uint8_t *input, uint32_t len,
                              uint8_t *output, uint32_t capacity, uint32_t *written);

/**
 * @brief Verify the expected GCM tag, return any final plaintext, and release the context.
 * @param ctx Active context initialized by @ref suf2_gcm_start.
 * @param tag Expected authentication tag, exactly @ref SUF2_TAG_SIZE bytes.
 * @param output Destination with capacity for @ref SUF2_TAG_SIZE final
 *        plaintext bytes.
 * @param written Required output pointer; receives the number of final
 *        plaintext bytes produced.
 * @return SUF2_OK when authentication succeeds, SUF2_E_GCM_TAG for an
 *         authentication mismatch, or SUF2_E_CRYPTO_BACKEND for provider
 *         failure.
 *
 * Releases the context on every return path. On failure, plaintext from the
 * operation must be treated as unauthenticated and discarded.
 */
suf2_status_t suf2_gcm_finish(suf2_gcm_t *ctx, const uint8_t tag[16], uint8_t output[16],
                              uint32_t *written);


#ifdef __cplusplus
}
#endif

#endif

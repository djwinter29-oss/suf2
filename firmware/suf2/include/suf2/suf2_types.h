// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

#ifndef SUF2_TYPES_H
#define SUF2_TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SUF2_BLOCK_SIZE 512u
#define SUF2_DIGEST_SIZE 32u
#define SUF2_PUBLIC_KEY_SIZE 65u
#define SUF2_SIGNATURE_SIZE 64u
#define SUF2_AES_KEY_SIZE 32u
#define SUF2_SALT_SIZE 16u
#define SUF2_TAG_SIZE 16u
#define SUF2_PRODUCT_NAME_SIZE 12u
#define SUF2_CREATOR_NAME_SIZE 16u
#define SUF2_MAX_REGIONS 4u
#define SUF2_MAX_MANIFEST_SIZE (120u + 40u * SUF2_MAX_REGIONS)

#ifndef SUF2_SHA256_CTX_SIZE
/**
 * @brief Storage capacity, in bytes, reserved for the selected SHA-256 context.
 *
 * Overrides must agree between the library, provider and every caller.
 * The provider context must fit and satisfy its alignment within
 * @ref suf2_sha256_t.
 */
#define SUF2_SHA256_CTX_SIZE 128u
#endif

/**
 * @brief Opaque SHA-256 storage shared by the region API and its provider.
 *
 * Only the crypto port may inspect or modify the provider bytes directly.
 */
typedef struct {
    union {
        uint64_t align; /**< Alignment provided to the backend context. */
        uint8_t bytes[SUF2_SHA256_CTX_SIZE]; /**< Private backend context storage. */
    } u; /**< Opaque aligned storage. */
} suf2_sha256_t;

/** @brief Firmware API status and bootloader diagnostic codes. */
typedef enum {
    SUF2_OK = 0,
    SUF2_E_BLOCK_FORMAT = 10,
    SUF2_E_BLOCK_BOUNDS,
    SUF2_E_PACKAGE_MISMATCH,
    SUF2_E_CONFLICTING_DUPLICATE,
    SUF2_E_BLOCK_COUNT,
    SUF2_E_PADDING,
    SUF2_E_SESSION_FAILED,
    SUF2_E_COVERAGE,
    SUF2_E_MANIFEST_FORMAT = 30,
    SUF2_E_POLICY_PRODUCT = 50,
    SUF2_E_POLICY_ADDRESS,
    SUF2_E_POLICY_SIZE,
    SUF2_E_POLICY_ENCRYPTION_REQUIRED,
    SUF2_E_POLICY_FAMILY,
    SUF2_E_UNKNOWN_KEY = 70,
    SUF2_E_SIGNATURE,
    SUF2_E_NO_DECRYPTION_KEY,
    SUF2_E_PLAINTEXT_DIGEST,
    SUF2_E_CRYPTO_BACKEND,
    SUF2_E_GCM_TAG,
    SUF2_E_STORAGE = 90,
    SUF2_E_ARGUMENT,
} suf2_status_t;

/** @brief Stable diagnostic name; returns "UNKNOWN" for an undefined code. */
const char *suf2_status_name(suf2_status_t status);

#ifdef __cplusplus
}
#endif
#endif

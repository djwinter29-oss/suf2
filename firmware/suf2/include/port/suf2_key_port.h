// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_key_port.h
 * @brief Integration contract for provisioned key lookup.
 *
 * The integration implements these operations using trusted local
 * provisioning; the portable core provides no key store. Never select a
 * package-supplied key or substitute another key when lookup fails.
 *
 * Include this header in key adapters, not application code. The core and
 * provider tests also include it directly.
 *
 * Key IDs may map to non-exportable hardware master keys. Derived package
 * keys must be returned as bytes under the current crypto-port contract.
 *
 * Configure the backend before processing and keep provisioning unchanged
 * while in use. Support concurrent calls with separate outputs or serialize
 * access in the integration. This port does not manage session state.
 */
#ifndef SUF2_KEY_PORT_H
#define SUF2_KEY_PORT_H

#include "suf2/suf2_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Result of one key-port operation. */
typedef enum {
    SUF2_KEY_OK = 0, /**< Requested operation succeeded. */
    SUF2_KEY_INVALID_ARGUMENT, /**< Required pointer is NULL or key ID is zero. */
    SUF2_KEY_NOT_FOUND, /**< The requested key is not provisioned. */
    SUF2_KEY_INVALID, /**< Provisioned key is invalid or unsuitable for the requested use. */
    SUF2_KEY_BACKEND_FAILED, /**< Provider access, validation, or derivation failed. */
} suf2_key_result_t;

/**
 * @brief Copy an authorized P-256 verification key.
 * @param key_id Nonzero ID of a trusted local key.
 * @param public_key Output buffer of at least @ref SUF2_PUBLIC_KEY_SIZE bytes.
 * @return SUF2_KEY_OK or a specific lookup failure.
 *
 * Return the uncompressed public point, never a private key. Return only keys
 * authorized for manifest verification; report other IDs as
 * SUF2_KEY_NOT_FOUND, even if stored by a broader provider. The crypto backend
 * validates the point during verification. The caller owns the copy; leave
 * the output unchanged on failure.
 */
suf2_key_result_t suf2_get_public_key(uint32_t key_id, uint8_t *public_key);

/**
 * @brief Derive the package encryption key from a provisioned master key.
 * @param key_id Nonzero ID of the trusted local master key.
 * @param salt Package salt, @ref SUF2_SALT_SIZE bytes.
 * @param package_key Output buffer of at least @ref SUF2_AES_KEY_SIZE bytes.
 * @return SUF2_KEY_OK or a specific key-port failure.
 *
 * Follow the key derivation in specification section 7.2, including its
 * domain-separation info, using an established provider. Software adapters may
 * use @ref suf2_hkdf_sha256. Never return the master key or use another
 * derivation.
 *
 * Leave output unchanged on failure and erase temporary secrets on every
 * path. The caller must erase the derived key when finished. The session
 * layer enforces key binding and one derivation attempt; do not retry failures.
 */
suf2_key_result_t suf2_get_encryption_key(uint32_t key_id, const uint8_t *salt,
                                          uint8_t *package_key);

#ifdef __cplusplus
}
#endif

#endif

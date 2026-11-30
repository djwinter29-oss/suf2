// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_key_port.h
 * @brief Integration-provided authorized-key backend contract.
 *
 * The bootloader integration implements these operations using trusted local
 * provisioning. The portable core supplies no key store or key-port
 * implementation. Never select keys supplied by a package or silently fall
 * back to another key when a requested key is unavailable.
 *
 * Include this contract in key adapter sources, not application code.
 * The library implementation and provider tests also include it directly.
 *
 * Public keys may be returned as bytes. The backend maps key IDs to trusted
 * provisioned keys, allowing non-exportable hardware master keys. Derived
 * package keys are returned as bytes for the current crypto-port interface;
 * keeping those keys non-exportable requires a different crypto-port contract.
 *
 * Configure the backend before processing and keep provisioning unchanged
 * while the library uses it. Implementations must support concurrent calls
 * with separate output buffers, or the integration must serialize access.
 * Results are per-call; this port does not manage package-session state.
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
 * @brief Copy a provisioned verification public key selected by ID.
 * @param key_id Nonzero ID of a trusted local P-256 verification key.
 * @param public_key Non-NULL output buffer of at least SUF2_PUBLIC_KEY_SIZE bytes.
 * @return SUF2_KEY_OK on success, or a specific key-port failure.
 *
 * Return the uncompressed P-256 public point, never a signing private key.
 * Return only keys authorized by the bootloader for manifest verification;
 * return SUF2_KEY_NOT_FOUND for IDs outside that authorized set, even if a
 * broader provider stores those keys.
 * Provisioning determines the authorized set; the crypto backend must reject
 * invalid P-256 points when verifying a signature. This getter need not repeat
 * that mathematical validation for each lookup. The caller owns the copied
 * bytes. Leave output unchanged on failure.
 */
suf2_key_result_t suf2_get_public_key(uint32_t key_id, uint8_t *public_key);

/**
 * @brief Get a derived package encryption key using a provisioned master key.
 * @param key_id Nonzero ID of the trusted local encryption master key.
 * @param salt Non-NULL input containing SUF2_SALT_SIZE package-salt bytes.
 * @param package_key Non-NULL output buffer of at least SUF2_AES_KEY_SIZE bytes.
 * @return SUF2_KEY_OK on success, or a specific key-port failure.
 *
 * Resolve and validate the master key selected by @p key_id. Implement the
 * cryptographic construction in specification section 7.2, including
 * its domain-separation info. Use an established cryptographic provider;
 * software-backed adapters may reuse suf2_hkdf_sha256 from the crypto port.
 * Never return the master key or substitute a different derivation.
 *
 * Leave output unchanged on failure and securely erase temporary secret
 * material on every return path. The caller owns the derived bytes and must
 * securely erase them when no longer needed. The package-session layer, not
 * this port, enforces binding and exactly-once derivation; do not retry a
 * failed derivation internally.
 */
suf2_key_result_t suf2_get_encryption_key(uint32_t key_id, const uint8_t *salt,
                                          uint8_t *package_key);

#ifdef __cplusplus
}
#endif

#endif

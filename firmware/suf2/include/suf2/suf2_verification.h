// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_verification.h
 * @brief SUF2 candidate, stored-image and boot verification API.
 */
#ifndef SUF2_VERIFICATION_H
#define SUF2_VERIFICATION_H

#include "suf2/suf2_receiver.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Verification (section 9) ------------------------------------------ */

/**
 * @brief Verify a complete received candidate against local policy and storage.
 * @param s Complete initialized session.
 * @param policy Same trusted policy object supplied in the session config.
 * @param target Same target object supplied in the session config.
 * @return SUF2_OK if manifest, signature, coverage, policy, and stored region
 *         digests all verify; SUF2_E_ARGUMENT for an invalid or incomplete
 *         session; otherwise the specific verification or storage error.
 *
 * The policy and target must be the same objects bound at session
 * initialization, so verification uses the key policy and address window
 * applied during reception. A verification failure moves the session to
 * @ref SUF2_STATE_FAILED and leaves it unauthorized. On success the session
 * is marked verified and its exact manifest may be borrowed with
 * @ref suf2_session_get_manifest. This function does not commit or make the
 * destination bootable.
 */
suf2_status_t suf2_verify_candidate(suf2_session_t *s, const suf2_policy_t *policy,
                                    const suf2_target_t *target);

/**
 * @brief Verify an untrusted manifest and a stored plaintext image.
 * @param manifest Serialized manifest bytes to parse and authenticate.
 * @param length Number of bytes in @p manifest.
 * @param policy Trusted local policy for the target and keys.
 * @param target Protected target address window for region checks and offsets.
 * @param image Reader for plaintext image bytes at target-relative offsets.
 * @param info Optional destination for decoded manifest fields; may be NULL.
 * @return SUF2_OK if manifest structure, local policy, signature, and every
 *         region digest verify; SUF2_E_ARGUMENT for missing required inputs;
 *         otherwise the specific verification or storage error.
 *
 * Useful for checking a RAM candidate before installation or for checking an
 * installed image. This function does not install, commit, or retain data.
 */
suf2_status_t suf2_verify_stored(const uint8_t *manifest, uint32_t length, const suf2_policy_t *policy,
                                 const suf2_target_t *target, const suf2_reader_t *image,
                                 suf2_manifest_t *info);

/**
 * @brief Verify a retained manifest and installed plaintext image at boot.
 * @param manifest Exact retained serialized manifest bytes.
 * @param length Number of bytes in @p manifest.
 * @param policy Protected local boot policy and trusted keys.
 * @param target Protected target address window for boot-time region checks.
 * @param image Reader for the installed execution view at target-relative offsets.
 * @param info Optional destination for decoded manifest fields; may be NULL.
 * @return SUF2_OK if the manifest, policy, signature, and installed region
 *         digests verify; SUF2_E_ARGUMENT for missing required inputs;
 *         otherwise the specific verification or storage error.
 *
 * Performs the same checks as @ref suf2_verify_stored. Call before every
 * application start and ensure the bytes read are the bytes that will execute.
 */
suf2_status_t suf2_verify_boot(const uint8_t *manifest, uint32_t length, const suf2_policy_t *policy,
                               const suf2_target_t *target, const suf2_reader_t *image,
                               suf2_manifest_t *info);

#ifdef __cplusplus
}
#endif

#endif

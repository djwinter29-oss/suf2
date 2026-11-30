// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

/**
 * @file suf2_format.h
 * @brief Private wire-format constants for the SUF2 implementation.
 *
 * The [specification](../../../docs/spec/suf2-specification.md) owns the wire
 * format; these constants support block processing and manifest verification.
 */
#ifndef SUF2_FORMAT_H
#define SUF2_FORMAT_H

#include "suf2/suf2_types.h"

/** @brief Fixed-width manifest creator-name field size. */
#define SUF2_CREATOR_SIZE SUF2_CREATOR_NAME_SIZE

/** @brief First SUF2 transport block start marker. */
#define SUF2_MAGIC_START0 0x32465553u
/** @brief Second SUF2 transport block start marker. */
#define SUF2_MAGIC_START1 0x9E5D5157u
/** @brief UF2 block end marker. */
#define SUF2_MAGIC_END 0x0AB16F30u
/** @brief UF2 flag indicating that the family identifier is present. */
#define SUF2_UF2_FLAG_FAMILY_ID 0x00002000u
/** @brief Required UF2 flags for SUF2 transport blocks. */
#define SUF2_BLOCK_FLAGS 0x00002001u
/** @brief Size of the SUF2 transport envelope in bytes. */
#define SUF2_ENVELOPE_SIZE 44u
/** @brief Maximum transport content bytes per block. */
#define SUF2_MAX_CONTENT 432u
/** @brief Byte offset of transport content within a UF2 block. */
#define SUF2_CONTENT_OFFSET (32u + SUF2_ENVELOPE_SIZE)

/** @brief Plaintext image transport kind. */
#define SUF2_TRANSPORT_IMAGE 8u
/** @brief Encrypted image transport kind. */
#define SUF2_TRANSPORT_IMAGE_ENCRYPTED 9u
/** @brief Plaintext manifest transport kind. */
#define SUF2_TRANSPORT_MANIFEST 10u
/** @brief Encrypted manifest transport kind. */
#define SUF2_TRANSPORT_MANIFEST_ENCRYPTED 11u

/** @brief Serialized manifest header size before its region table. */
#define SUF2_MANIFEST_HEADER_SIZE 56u
/** @brief Serialized size of one manifest region entry. */
#define SUF2_REGION_ENTRY_SIZE 40u
/** @brief Fixed manifest size including its signature but excluding regions. */
#define SUF2_MANIFEST_FIXED_SIZE 120u

#endif

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Private constants for SUF2 block and manifest parsing.
//!
//! The specification defines the format; these constants support its
//! implementation and mirror `suf2_format.h`.

pub(crate) const MAGIC_START0: u32 = 0x3246_5553;
pub(crate) const MAGIC_START1: u32 = 0x9E5D_5157;
pub(crate) const MAGIC_END: u32 = 0x0AB1_6F30;
pub(crate) const UF2_FLAG_FAMILY_ID: u32 = 0x0000_2000;
pub(crate) const BLOCK_FLAGS: u32 = 0x0000_2001;
pub(crate) const ENVELOPE_SIZE: usize = 44;
pub(crate) const CONTENT_OFFSET: usize = 32 + ENVELOPE_SIZE;

// Byte offsets inside a 512-byte UF2 block.
pub(crate) const OFF_MAGIC_START1: usize = 4;
pub(crate) const OFF_UF2_FLAGS: usize = 8;
pub(crate) const OFF_ADDRESS: usize = 12;
pub(crate) const OFF_PAYLOAD_SIZE: usize = 16;
pub(crate) const OFF_BLOCK_NO: usize = 20;
pub(crate) const OFF_NUM_BLOCKS: usize = 24;
pub(crate) const OFF_FAMILY: usize = 28;
pub(crate) const OFF_USEFUL: usize = 32;
pub(crate) const OFF_TRANSPORT_FLAGS: usize = 36;
pub(crate) const OFF_KEY_ID: usize = 40;
pub(crate) const OFF_SALT: usize = 44;
pub(crate) const OFF_TAG: usize = 60;
pub(crate) const OFF_MAGIC_END: usize = 508;

pub(crate) const TRANSPORT_IMAGE: u32 = 8;
pub(crate) const TRANSPORT_MANIFEST_ENCRYPTED: u32 = 11;

pub(crate) const MANIFEST_HEADER_SIZE: usize = 56;
pub(crate) const REGION_ENTRY_SIZE: usize = 40;
pub(crate) const MANIFEST_FIXED_SIZE: usize = 120;

/// Exclusive upper bound of the 32-bit address space.
pub(crate) const ADDRESS_LIMIT: u64 = 0x1_0000_0000;

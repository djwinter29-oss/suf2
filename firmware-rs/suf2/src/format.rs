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

pub(crate) const TRANSPORT_IMAGE: u32 = 8;
pub(crate) const TRANSPORT_MANIFEST_ENCRYPTED: u32 = 11;

pub(crate) const MANIFEST_HEADER_SIZE: usize = 56;
pub(crate) const REGION_ENTRY_SIZE: usize = 40;
pub(crate) const MANIFEST_FIXED_SIZE: usize = 120;

/// Exclusive upper bound of the 32-bit address space.
pub(crate) const ADDRESS_LIMIT: u64 = 0x1_0000_0000;

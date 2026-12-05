// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Board-local update logic: collection, image verification and the install journal.
//!
//! This mirrors the C demo's `update/` code (`receiver.c`, `image_verify.c`)
//! and the install journal layout of `flash_store.c`. It is demo code built on
//! the portable `suf2-receiver` library, not part of that library, and has no
//! unit tests: validate it by building and by testing on real hardware.

mod collect;
pub mod journal;
mod verify;

pub use collect::{Collector, Phase, SectorResult};
pub use verify::{package_id, verify_installed, PACKAGE_ID_SIZE};

use suf2_receiver::Status;

/// Trusted local acceptance policy, like the C `boot_policy_t`.
#[derive(Clone, Copy)]
pub struct Policy {
    pub product_name: [u8; 12],
    pub family_id: u32,
    pub max_regions: u32,
    pub require_encryption: bool,
    pub has_decryption_key: bool,
}

/// Executable window of the application, like the C `boot_target_t`.
#[derive(Clone, Copy)]
pub struct Target {
    pub execution_base: u32,
    pub max_image_size: u32,
    pub region_alignment: u32,
}

/// Read access to image bytes at offsets from `Target::execution_base`.
pub trait Reader {
    fn read(&self, offset: u32, buf: &mut [u8]) -> Result<(), Status>;
}

/// Writable image staging. Blocks go straight into the application slot.
pub trait Staging: Reader {
    /// Called before the first image block of a package.
    fn begin(&mut self) -> Result<(), Status>;
    fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), Status>;
}

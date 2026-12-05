// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Integration contract for host writes to the virtual FAT16 drive.
//!
//! The bootloader implements this operation and calls it from its host-write
//! callback. The portable [`disk`](crate::disk) module only reads and does not
//! need this trait.

use crate::types::Status;

/// Host-write sink implemented by the bootloader receiver.
pub trait DiskWritePort {
    /// Pass a host-write fragment to the bootloader receiver.
    ///
    /// `offset` is a byte offset from `lba` and may cross sector boundaries.
    /// The bootloader buffers fragments and forwards only complete
    /// [`BLOCK_SIZE`](crate::types::BLOCK_SIZE)-byte sectors. Preserve sector
    /// identity, serialize calls, and reject unsupported ordering. Reset
    /// pending data on disconnect, eject or transfer error. Never treat disk
    /// addresses as image addresses or write host data directly to executable
    /// storage. Consuming data does not accept or authorize a package.
    ///
    /// Returns [`Status::Argument`] for invalid arguments, range or ordering,
    /// or another integration error.
    fn disk_write(&mut self, lba: u32, offset: u32, buffer: &[u8]) -> Result<(), Status>;
}

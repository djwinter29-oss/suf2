// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Install journal layout, byte-compatible with the C demo's `flash_store.c`.
//!
//! The META sector holds the manifest, followed by a commit record in its
//! last page. A manifest without a matching commit record is `Pending`.

use suf2_receiver::{Status, MAX_MANIFEST_SIZE};

pub const JOURNAL_MAGIC: u32 = 0x4C4A_3253;
pub const COMMIT_MAGIC: u32 = 0x4B4F_3253;
pub const JOURNAL_VERSION: u32 = 2;
pub const JOURNAL_END: usize = 12 + MAX_MANIFEST_SIZE;
pub const JOURNAL_SIZE: usize = JOURNAL_END + 4;
pub const COMMIT_SIZE: usize = 24;

const FIXED_SIZE: usize = 120;
const REGION_ENTRY_SIZE: usize = 40;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MetaState {
    Empty,
    Pending,
    Committed,
}

fn rd32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// Journal bytes to program from the start of the META sector, 0xff padded.
pub fn encode_journal(manifest: &[u8], out: &mut [u8; JOURNAL_SIZE]) -> Result<(), Status> {
    if manifest.len() > MAX_MANIFEST_SIZE {
        return Err(Status::Argument);
    }
    out.fill(0xff);
    out[..4].copy_from_slice(&JOURNAL_MAGIC.to_le_bytes());
    out[4..8].copy_from_slice(&JOURNAL_VERSION.to_le_bytes());
    out[8..12].copy_from_slice(&(manifest.len() as u32).to_le_bytes());
    out[12..12 + manifest.len()].copy_from_slice(manifest);
    out[JOURNAL_END..].copy_from_slice(&(!JOURNAL_MAGIC).to_le_bytes());
    Ok(())
}

/// Commit record bytes for the last page of the META sector.
pub fn encode_commit(id: &[u8; 16]) -> [u8; COMMIT_SIZE] {
    let mut out = [0xff; COMMIT_SIZE];
    out[..4].copy_from_slice(&COMMIT_MAGIC.to_le_bytes());
    out[4..20].copy_from_slice(id);
    out[20..].copy_from_slice(&(!COMMIT_MAGIC).to_le_bytes());
    out
}

/// Manifest length from a valid journal, or `None` when empty or damaged.
pub fn decode_journal(journal: &[u8; JOURNAL_SIZE]) -> Option<usize> {
    let length = rd32(&journal[8..]) as usize;
    let valid = rd32(journal) == JOURNAL_MAGIC
        && rd32(&journal[4..]) == JOURNAL_VERSION
        && rd32(&journal[JOURNAL_END..]) == !JOURNAL_MAGIC
        && (FIXED_SIZE + REGION_ENTRY_SIZE..=MAX_MANIFEST_SIZE).contains(&length);
    valid.then_some(length)
}

/// Package ID from a well-formed commit record.
pub fn decode_commit(commit: &[u8; COMMIT_SIZE]) -> Option<[u8; 16]> {
    if rd32(commit) != COMMIT_MAGIC || rd32(&commit[20..]) != !COMMIT_MAGIC {
        return None;
    }
    let mut id = [0u8; 16];
    id.copy_from_slice(&commit[4..20]);
    Some(id)
}

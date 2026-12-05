// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Flash storage for the application slot and the install journal on STM32H753.
//!
//! Follows the C demo's `flash_store.c`: flash is erased in 128 KiB sectors and
//! programmed in 32-byte ECC words that may be written only once after an
//! erase. The sector being received is assembled in a RAM cache and flushed
//! when the session moves on or finishes. Unlike RP2 there is no need to run
//! from RAM; the core simply stalls while the bank is busy.

use core::ptr::{read_volatile, write_volatile};

use crate::update::journal::{self, MetaState, COMMIT_SIZE, JOURNAL_SIZE};
use crate::update::{package_id, verify_installed, Policy, Reader, Staging, Target};
use suf2_receiver::port::crypto::CryptoPort;
use suf2_receiver::port::key::KeyPort;
use suf2_receiver::Status;

use crate::board::millis;
use crate::config::{APP_OFFSET, FLASH_BASE, FLASH_SIZE, META_OFFSET, SLOT_SIZE};

const SECTOR: usize = 0x2_0000;
const WORD: usize = 32;
const BANK_SIZE: u32 = 0x10_0000;
const COMMIT_OFFSET: usize = SECTOR - WORD;
const JOURNAL_PROGRAM_SIZE: usize = JOURNAL_SIZE.div_ceil(WORD) * WORD;
const OPERATION_TIMEOUT_MS: u32 = 10_000;

const _: () = assert!(
    JOURNAL_PROGRAM_SIZE <= COMMIT_OFFSET,
    "journal must not reach the commit word"
);
const _: () = assert!(COMMIT_SIZE <= WORD);
const _: () = assert!(
    META_OFFSET as usize % SECTOR == 0
        && APP_OFFSET as usize % SECTOR == 0
        && SLOT_SIZE as usize % SECTOR == 0
);

const FLASH_REGS: u32 = 0x5200_2000;
const KEYR: u32 = 0x04;
const CR: u32 = 0x0c;
const SR: u32 = 0x10;
const CCR: u32 = 0x14;
const BANK2_REGS: u32 = 0x100;

const CR_LOCK: u32 = 1 << 0;
const CR_PG: u32 = 1 << 1;
const CR_SER: u32 = 1 << 2;
const CR_PSIZE_X32: u32 = 0x2 << 4;
const CR_START: u32 = 1 << 7;
const CR_SNB_SHIFT: u32 = 8;
const SR_BSY_QW: u32 = (1 << 0) | (1 << 2);
// WRPERR, PGSERR, STRBERR, INCERR, OPERR, RDPERR, RDSERR, SNECCERR, DBECCERR
const SR_ERRORS: u32 = 0x07ee_0000;
const CCR_CLEAR_ALL: u32 = 0x1fef_0000;
const KEY1: u32 = 0x4567_0123;
const KEY2: u32 = 0xcdef_89ab;

fn reg(offset: u32, bank2: bool) -> *mut u32 {
    (FLASH_REGS + offset + if bank2 { BANK2_REGS } else { 0 }) as *mut u32
}

fn flash(offset: u32, len: usize) -> &'static [u8] {
    // SAFETY: flash is memory mapped read-only; callers keep offset + len inside flash.
    unsafe { core::slice::from_raw_parts((FLASH_BASE + offset) as *const u8, len) }
}

fn writable(offset: u32, len: usize) -> bool {
    offset >= META_OFFSET
        && len <= FLASH_SIZE as usize
        && offset as usize <= FLASH_SIZE as usize - len
}

/// Unlocks the bank for one operation and always locks it again.
fn operation(offset: u32, body: impl FnOnce(bool) -> Result<(), Status>) -> Result<(), Status> {
    let bank2 = offset >= BANK_SIZE;
    // SAFETY: fixed FLASH controller registers; the loader is the only code running.
    unsafe {
        if read_volatile(reg(CR, bank2)) & CR_LOCK != 0 {
            write_volatile(reg(KEYR, bank2), KEY1);
            write_volatile(reg(KEYR, bank2), KEY2);
        }
        if read_volatile(reg(CR, bank2)) & CR_LOCK != 0 {
            return Err(Status::Storage);
        }
        write_volatile(reg(CCR, bank2), CCR_CLEAR_ALL);
    }
    let result = body(bank2);
    // SAFETY: as above.
    unsafe {
        write_volatile(reg(CCR, bank2), CCR_CLEAR_ALL);
        let cr = read_volatile(reg(CR, bank2));
        write_volatile(
            reg(CR, bank2),
            (cr & !(CR_PG | CR_SER | CR_START)) | CR_LOCK,
        );
    }
    result
}

fn wait(bank2: bool) -> Result<(), Status> {
    let start = millis();
    // SAFETY: fixed FLASH controller register.
    while unsafe { read_volatile(reg(SR, bank2)) } & SR_BSY_QW != 0 {
        if millis().wrapping_sub(start) > OPERATION_TIMEOUT_MS {
            return Err(Status::Storage);
        }
    }
    if unsafe { read_volatile(reg(SR, bank2)) } & SR_ERRORS != 0 {
        return Err(Status::Storage);
    }
    Ok(())
}

fn erase_sector(offset: u32) -> Result<(), Status> {
    if !writable(offset, SECTOR) || offset as usize % SECTOR != 0 {
        return Err(Status::Storage);
    }
    operation(offset, |bank2| {
        let sector = (offset % BANK_SIZE) / SECTOR as u32;
        // SAFETY: range checked above.
        unsafe {
            write_volatile(
                reg(CR, bank2),
                CR_SER | CR_PSIZE_X32 | (sector << CR_SNB_SHIFT),
            );
            write_volatile(
                reg(CR, bank2),
                CR_SER | CR_PSIZE_X32 | (sector << CR_SNB_SHIFT) | CR_START,
            );
        }
        wait(bank2)?;
        if flash(offset, SECTOR).iter().all(|&b| b == 0xff) {
            Ok(())
        } else {
            Err(Status::Storage)
        }
    })
}

/// Program whole 32-byte words that are currently erased.
fn program_words(offset: u32, data: &[u8]) -> Result<(), Status> {
    if !writable(offset, data.len()) || offset as usize % WORD != 0 || data.len() % WORD != 0 {
        return Err(Status::Storage);
    }
    operation(offset, |bank2| {
        for (index, word) in data.chunks_exact(WORD).enumerate() {
            let target = (FLASH_BASE + offset) as usize + index * WORD;
            // SAFETY: range checked above; a flash word is eight 32-bit writes.
            unsafe {
                write_volatile(reg(CR, bank2), CR_PG | CR_PSIZE_X32);
                core::arch::asm!("isb", "dsb", options(nostack, preserves_flags));
                for (i, chunk) in word.chunks_exact(4).enumerate() {
                    let value = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                    write_volatile((target + 4 * i) as *mut u32, value);
                }
                core::arch::asm!("isb", "dsb", options(nostack, preserves_flags));
            }
            wait(bank2)?;
        }
        Ok(())
    })?;
    if flash(offset, data.len()) == data {
        Ok(())
    } else {
        Err(Status::Storage)
    }
}

/// The application slot and its journal sector.
pub struct FlashStore {
    cache: [u8; SECTOR],
    /// Slot offset of the sector held in `cache`.
    cached: Option<u32>,
    dirty: bool,
}

impl FlashStore {
    pub const fn new() -> Self {
        Self {
            cache: [0; SECTOR],
            cached: None,
            dirty: false,
        }
    }

    /// Write the cached sector back, erasing only when a word must gain set bits.
    fn flush(&mut self) -> Result<(), Status> {
        let Some(slot_sector) = self.cached else {
            return Ok(());
        };
        if !self.dirty {
            return Ok(());
        }
        let physical = APP_OFFSET + slot_sector;
        let current = flash(physical, SECTOR);
        let erased = |word: &[u8]| word.iter().all(|&b| b == 0xff);
        let erase_required = current
            .chunks_exact(WORD)
            .zip(self.cache.chunks_exact(WORD))
            .any(|(old, new)| old != new && !erased(old));
        if erase_required {
            erase_sector(physical)?;
        }
        for (index, new) in self.cache.chunks_exact(WORD).enumerate() {
            let old = &flash(physical, SECTOR)[index * WORD..][..WORD];
            if old != new && erased(old) && !erased(new) {
                program_words(physical + (index * WORD) as u32, new)?;
            }
        }
        if flash(physical, SECTOR) != &self.cache[..] {
            return Err(Status::Storage);
        }
        self.dirty = false;
        Ok(())
    }

    fn load(&mut self, slot_sector: u32) -> Result<(), Status> {
        if self.cached == Some(slot_sector) {
            return Ok(());
        }
        self.flush()?;
        self.cache
            .copy_from_slice(flash(APP_OFFSET + slot_sector, SECTOR));
        self.cached = Some(slot_sector);
        Ok(())
    }

    /// Persist the manifest and a matching commit record in the META sector.
    fn write_journal<C: CryptoPort>(&mut self, crypto: &C, manifest: &[u8]) -> Result<(), Status> {
        let id = package_id(crypto, manifest)?;
        let mut journal = [0xffu8; JOURNAL_PROGRAM_SIZE];
        let mut head = [0u8; JOURNAL_SIZE];
        journal::encode_journal(manifest, &mut head)?;
        journal[..JOURNAL_SIZE].copy_from_slice(&head);
        erase_sector(META_OFFSET)?;
        program_words(META_OFFSET, &journal)?;

        let mut commit = [0xffu8; WORD];
        commit[..COMMIT_SIZE].copy_from_slice(&journal::encode_commit(&id));
        program_words(META_OFFSET + COMMIT_OFFSET as u32, &commit)
    }

    /// Read the journal into `manifest`; returns the state and its length.
    pub fn read_meta<C: CryptoPort>(
        crypto: &C,
        manifest: &mut [u8; suf2_receiver::MAX_MANIFEST_SIZE],
    ) -> Result<(MetaState, usize), Status> {
        let mut journal = [0u8; JOURNAL_SIZE];
        journal.copy_from_slice(flash(META_OFFSET, JOURNAL_SIZE));
        let Some(length) = journal::decode_journal(&journal) else {
            return Ok((MetaState::Empty, 0));
        };
        manifest[..length].copy_from_slice(&journal[12..12 + length]);
        let mut commit = [0u8; COMMIT_SIZE];
        commit.copy_from_slice(flash(META_OFFSET + COMMIT_OFFSET as u32, COMMIT_SIZE));
        let Some(committed) = journal::decode_commit(&commit) else {
            return Ok((MetaState::Pending, length));
        };
        let id = package_id(crypto, &manifest[..length])?;
        Ok((
            if id == committed {
                MetaState::Committed
            } else {
                MetaState::Pending
            },
            length,
        ))
    }

    /// Finish an interrupted install if the slot still verifies against the journaled manifest.
    pub fn commit<C: CryptoPort, K: KeyPort>(
        &mut self,
        crypto: &C,
        keys: &K,
        manifest: &[u8],
        policy: &Policy,
        target: &Target,
    ) -> Result<(), Status> {
        verify_installed(crypto, keys, manifest, policy, target, &*self)?;
        self.write_journal(crypto, manifest)
    }

    /// Flush the last sector, verify the completed package, then journal and commit it.
    pub fn finish<C: CryptoPort, K: KeyPort, const N: usize>(
        &mut self,
        crypto: &C,
        keys: &K,
        collector: &mut crate::update::Collector<N>,
        policy: &Policy,
        target: &Target,
    ) -> Result<(), Status> {
        self.flush()?;
        collector.verify_candidate(crypto, keys, &*self)?;
        verify_installed(crypto, keys, collector.manifest(), policy, target, &*self)?;
        self.write_journal(crypto, collector.manifest())
    }
}

impl Reader for FlashStore {
    fn read(&self, offset: u32, buf: &mut [u8]) -> Result<(), Status> {
        if buf.len() > SLOT_SIZE as usize || offset as usize > SLOT_SIZE as usize - buf.len() {
            return Err(Status::Storage);
        }
        buf.copy_from_slice(flash(APP_OFFSET + offset, buf.len()));
        if let Some(sector) = self.cached.filter(|_| self.dirty) {
            let (start, end) = (offset as usize, offset as usize + buf.len());
            let (cache_start, cache_end) = (sector as usize, sector as usize + SECTOR);
            let (from, to) = (start.max(cache_start), end.min(cache_end));
            if from < to {
                buf[from - start..to - start]
                    .copy_from_slice(&self.cache[from - cache_start..to - cache_start]);
            }
        }
        Ok(())
    }
}

impl Staging for FlashStore {
    fn begin(&mut self) -> Result<(), Status> {
        self.cached = None;
        self.dirty = false;
        erase_sector(META_OFFSET)
    }

    fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), Status> {
        if data.is_empty()
            || data.len() > SLOT_SIZE as usize
            || offset as usize > SLOT_SIZE as usize - data.len()
        {
            return Err(Status::Storage);
        }
        let mut done = 0;
        while done < data.len() {
            let position = offset as usize + done;
            let sector = position / SECTOR * SECTOR;
            let in_sector = position - sector;
            let n = (SECTOR - in_sector).min(data.len() - done);
            self.load(sector as u32)?;
            self.cache[in_sector..in_sector + n].copy_from_slice(&data[done..done + n]);
            self.dirty = true;
            done += n;
        }
        Ok(())
    }
}

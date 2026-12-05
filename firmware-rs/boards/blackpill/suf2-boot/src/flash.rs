// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Flash storage for the application slot and the install journal on STM32F411.
//!
//! Follows the C demo's `flash_store.c`: the package profile aligns each
//! region to a 128 KiB sector, so a slot sector is erased the first time a
//! session writes to it and then programmed word by word. That avoids a RAM
//! sector cache on this 128 KiB SRAM device.

use core::ptr::{read_volatile, write_volatile};

use crate::update::journal::{self, MetaState, COMMIT_SIZE, JOURNAL_SIZE};
use crate::update::{package_id, verify_installed, Policy, Reader, Staging, Target};
use suf2_receiver::port::crypto::CryptoPort;
use suf2_receiver::port::key::KeyPort;
use suf2_receiver::Status;

use crate::config::{APP_OFFSET, FLASH_BASE, FLASH_SIZE, META_OFFSET, SLOT_SIZE};

const SECTOR: usize = 0x2_0000;
const WORD: usize = 4;
const JOURNAL_PROGRAM_SIZE: usize = JOURNAL_SIZE.div_ceil(WORD) * WORD;
const COMMIT_PROGRAM_SIZE: usize = COMMIT_SIZE.div_ceil(WORD) * WORD;
const COMMIT_OFFSET: usize = SECTOR - COMMIT_PROGRAM_SIZE;
const APP_SECTORS: usize = SLOT_SIZE as usize / SECTOR;

const _: () = assert!(
    JOURNAL_PROGRAM_SIZE <= COMMIT_OFFSET,
    "journal must not reach the commit word"
);
const _: () = assert!(APP_SECTORS <= 32, "app-sector erase bitmap is too small");
const _: () = assert!(
    META_OFFSET as usize % SECTOR == 0
        && APP_OFFSET as usize % SECTOR == 0
        && SLOT_SIZE as usize % SECTOR == 0
);

const FLASH_REGS: u32 = 0x4002_3c00;
const ACR: *mut u32 = FLASH_REGS as *mut u32;
const KEYR: *mut u32 = (FLASH_REGS + 0x04) as *mut u32;
const SR: *mut u32 = (FLASH_REGS + 0x0c) as *mut u32;
const CR: *mut u32 = (FLASH_REGS + 0x10) as *mut u32;

const SR_EOP: u32 = 1 << 0;
const SR_BSY: u32 = 1 << 16;
// OPERR, WRPERR, PGAERR, PGPERR, PGSERR, RDERR
const SR_ERRORS: u32 = (1 << 1) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8);
const CR_PG: u32 = 1 << 0;
const CR_SER: u32 = 1 << 1;
const CR_SNB_SHIFT: u32 = 3;
const CR_PSIZE_X32: u32 = 0x2 << 8;
const CR_STRT: u32 = 1 << 16;
const CR_LOCK: u32 = 1 << 31;
const ACR_CACHES: u32 = (1 << 9) | (1 << 10);
const ACR_RESETS: u32 = (1 << 11) | (1 << 12);

fn flash(offset: u32, len: usize) -> &'static [u8] {
    // SAFETY: flash is memory mapped read-only; callers keep offset + len inside flash.
    unsafe { core::slice::from_raw_parts((FLASH_BASE + offset) as *const u8, len) }
}

fn writable(offset: u32, len: usize) -> bool {
    offset >= META_OFFSET
        && len <= FLASH_SIZE as usize
        && offset as usize <= FLASH_SIZE as usize - len
}

/// F411 sectors: four of 16 KiB, one of 64 KiB, then 128 KiB each.
fn sector_number(offset: u32) -> u32 {
    match offset {
        0..=0xffff => offset / 0x4000,
        0x1_0000..=0x1_ffff => 4,
        _ => 5 + (offset - 0x2_0000) / SECTOR as u32,
    }
}

fn unlock() {
    // SAFETY: fixed FLASH controller registers; the loader is the only code running.
    unsafe {
        if read_volatile(CR) & CR_LOCK != 0 {
            write_volatile(KEYR, 0x4567_0123);
            write_volatile(KEYR, 0xcdef_89ab);
        }
    }
}

fn result() -> Result<(), Status> {
    // SAFETY: as for `unlock`.
    unsafe {
        while read_volatile(SR) & SR_BSY != 0 {}
        let errors = read_volatile(SR) & SR_ERRORS;
        write_volatile(SR, errors | SR_EOP);
        if errors == 0 {
            Ok(())
        } else {
            Err(Status::Storage)
        }
    }
}

/// Drop stale instruction and data cache lines after the flash contents changed.
fn reset_caches() {
    // SAFETY: as for `unlock`.
    unsafe {
        let acr = read_volatile(ACR);
        write_volatile(ACR, acr & !ACR_CACHES);
        write_volatile(ACR, (acr & !ACR_CACHES) | ACR_RESETS);
        write_volatile(ACR, acr & !(ACR_CACHES | ACR_RESETS));
        write_volatile(ACR, acr & !ACR_RESETS);
    }
}

fn erase_sector(offset: u32) -> Result<(), Status> {
    if !writable(offset, SECTOR) || offset as usize % SECTOR != 0 {
        return Err(Status::Storage);
    }
    unlock();
    let control = CR_SER | CR_PSIZE_X32 | (sector_number(offset) << CR_SNB_SHIFT);
    // SAFETY: range checked above.
    let status = unsafe {
        write_volatile(SR, SR_ERRORS | SR_EOP);
        write_volatile(CR, control);
        write_volatile(CR, control | CR_STRT);
        let status = result();
        write_volatile(CR, CR_LOCK);
        status
    };
    status?;
    reset_caches();
    if flash(offset, SECTOR).iter().all(|&b| b == 0xff) {
        Ok(())
    } else {
        Err(Status::Storage)
    }
}

fn program_word(offset: u32, bytes: [u8; WORD]) -> Result<(), Status> {
    if !writable(offset, WORD) || offset as usize % WORD != 0 {
        return Err(Status::Storage);
    }
    let destination = (FLASH_BASE + offset) as *mut u32;
    let value = u32::from_le_bytes(bytes);
    // SAFETY: range checked above; the word must still be erased.
    unsafe {
        if read_volatile(destination) != u32::MAX {
            return Err(Status::Storage);
        }
        unlock();
        write_volatile(SR, SR_ERRORS | SR_EOP);
        write_volatile(CR, CR_PG | CR_PSIZE_X32);
        write_volatile(destination, value);
        let status = result();
        write_volatile(CR, CR_LOCK);
        status?;
        reset_caches();
        if read_volatile(destination) != value {
            return Err(Status::Storage);
        }
    }
    Ok(())
}

fn program(offset: u32, data: &[u8]) -> Result<(), Status> {
    for (index, word) in data.chunks_exact(WORD).enumerate() {
        program_word(
            offset + (index * WORD) as u32,
            [word[0], word[1], word[2], word[3]],
        )?;
    }
    Ok(())
}

/// The application slot and its journal sector.
pub struct FlashStore {
    erased_app_sectors: u32,
    scratch: [u8; JOURNAL_PROGRAM_SIZE],
}

impl FlashStore {
    pub const fn new() -> Self {
        Self {
            erased_app_sectors: 0,
            scratch: [0; JOURNAL_PROGRAM_SIZE],
        }
    }

    fn ensure_app_sector(&mut self, slot_offset: usize) -> Result<(), Status> {
        let index = slot_offset / SECTOR;
        if index >= APP_SECTORS {
            return Err(Status::Storage);
        }
        if self.erased_app_sectors & (1 << index) == 0 {
            erase_sector(APP_OFFSET + (index * SECTOR) as u32)?;
            self.erased_app_sectors |= 1 << index;
        }
        Ok(())
    }

    /// Persist the manifest and a matching commit record in the META sector.
    fn write_journal<C: CryptoPort>(&mut self, crypto: &C, manifest: &[u8]) -> Result<(), Status> {
        let id = package_id(crypto, manifest)?;
        let mut head = [0u8; JOURNAL_SIZE];
        journal::encode_journal(manifest, &mut head)?;
        self.scratch.fill(0xff);
        self.scratch[..JOURNAL_SIZE].copy_from_slice(&head);
        erase_sector(META_OFFSET)?;
        program(META_OFFSET, &self.scratch)?;

        let mut commit = [0xffu8; COMMIT_PROGRAM_SIZE];
        commit[..COMMIT_SIZE].copy_from_slice(&journal::encode_commit(&id));
        program(META_OFFSET + COMMIT_OFFSET as u32, &commit)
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

    /// Verify the completed package, then journal and commit it.
    pub fn finish<C: CryptoPort, K: KeyPort, const N: usize>(
        &mut self,
        crypto: &C,
        keys: &K,
        collector: &mut crate::update::Collector<N>,
        policy: &Policy,
        target: &Target,
    ) -> Result<(), Status> {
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
        Ok(())
    }
}

impl Staging for FlashStore {
    fn begin(&mut self) -> Result<(), Status> {
        self.erased_app_sectors = 0;
        erase_sector(META_OFFSET)
    }

    fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), Status> {
        if data.is_empty()
            || offset as usize % WORD != 0
            || data.len() > SLOT_SIZE as usize
            || offset as usize > SLOT_SIZE as usize - data.len()
        {
            return Err(Status::Storage);
        }
        for (index, chunk) in data.chunks(WORD).enumerate() {
            let position = offset as usize + index * WORD;
            self.ensure_app_sector(position)?;
            let mut word = [0xffu8; WORD];
            word[..chunk.len()].copy_from_slice(chunk);
            program_word(APP_OFFSET + position as u32, word)?;
        }
        Ok(())
    }
}

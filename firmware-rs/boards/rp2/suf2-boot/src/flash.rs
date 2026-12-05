// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Flash storage for the application slot and the install journal.
//!
//! Layout and behavior follow the C demo's `flash_store.c`. Erase and program
//! run from RAM with interrupts off because the boot ROM routines take flash
//! out of XIP mode.

use crate::hal::rom_data;
use crate::update::journal::{self, MetaState, COMMIT_SIZE, JOURNAL_SIZE};
use crate::update::{package_id, verify_installed, Policy, Reader, Staging, Target};
use suf2_receiver::port::crypto::CryptoPort;
use suf2_receiver::port::key::KeyPort;
use suf2_receiver::Status;

use crate::config::{APP_OFFSET, FLASH_SIZE, META_OFFSET, SLOT_SIZE};

const XIP_BASE: u32 = 0x1000_0000;
const SECTOR: usize = 4096;
const PAGE: usize = 256;
const BLOCK_ERASE_SIZE: u32 = 65536;
const BLOCK_ERASE_CMD: u8 = 0xd8;
const COMMIT_OFFSET: usize = SECTOR - PAGE;
const JOURNAL_PROGRAM_SIZE: usize = JOURNAL_SIZE.div_ceil(PAGE) * PAGE;

const _: () = assert!(
    JOURNAL_PROGRAM_SIZE <= COMMIT_OFFSET,
    "journal must not reach the commit page"
);
const _: () = assert!(
    META_OFFSET as usize % SECTOR == 0
        && APP_OFFSET as usize % SECTOR == 0
        && SLOT_SIZE as usize % SECTOR == 0
);

fn xip(offset: u32, len: usize) -> &'static [u8] {
    // SAFETY: flash is memory mapped read-only at XIP_BASE; callers keep offset + len inside flash.
    unsafe { core::slice::from_raw_parts((XIP_BASE + offset) as *const u8, len) }
}

fn writable(offset: u32, len: usize) -> bool {
    offset >= META_OFFSET
        && len <= FLASH_SIZE as usize
        && offset as usize <= FLASH_SIZE as usize - len
}

#[inline(never)]
#[link_section = ".data.suf2_flash_erase"]
unsafe fn ram_erase(offset: u32, len: usize) {
    let connect = rom_data::connect_internal_flash::ptr();
    let exit_xip = rom_data::flash_exit_xip::ptr();
    let erase = rom_data::flash_range_erase::ptr();
    let flush = rom_data::flash_flush_cache::ptr();
    let enter_xip = rom_data::flash_enter_cmd_xip::ptr();
    connect();
    exit_xip();
    erase(offset, len, BLOCK_ERASE_SIZE, BLOCK_ERASE_CMD);
    flush();
    enter_xip();
}

#[inline(never)]
#[link_section = ".data.suf2_flash_program"]
unsafe fn ram_program(offset: u32, data: *const u8, len: usize) {
    let connect = rom_data::connect_internal_flash::ptr();
    let exit_xip = rom_data::flash_exit_xip::ptr();
    let program = rom_data::flash_range_program::ptr();
    let flush = rom_data::flash_flush_cache::ptr();
    let enter_xip = rom_data::flash_enter_cmd_xip::ptr();
    connect();
    exit_xip();
    program(offset, data, len);
    flush();
    enter_xip();
}

fn erase_flash(offset: u32, len: usize) -> Result<(), Status> {
    if !writable(offset, len) || offset as usize % SECTOR != 0 || len % SECTOR != 0 {
        return Err(Status::Storage);
    }
    // SAFETY: range checked above; interrupts are off and the routine runs from RAM.
    cortex_m::interrupt::free(|_| unsafe { ram_erase(offset, len) });
    Ok(())
}

fn program_flash(offset: u32, data: &[u8]) -> Result<(), Status> {
    if !writable(offset, data.len()) || offset as usize % PAGE != 0 || data.len() % PAGE != 0 {
        return Err(Status::Storage);
    }
    // SAFETY: range checked above; `data` is in RAM and interrupts are off.
    cortex_m::interrupt::free(|_| unsafe { ram_program(offset, data.as_ptr(), data.len()) });
    if xip(offset, data.len()) == data {
        Ok(())
    } else {
        Err(Status::Storage)
    }
}

/// The application slot and its journal sector.
pub struct FlashStore {
    scratch: [u8; SECTOR],
}

impl FlashStore {
    pub const fn new() -> Self {
        Self {
            scratch: [0; SECTOR],
        }
    }

    fn update_sector(
        &mut self,
        slot_sector: usize,
        in_sector: usize,
        data: &[u8],
    ) -> Result<(), Status> {
        if slot_sector % SECTOR != 0
            || slot_sector > SLOT_SIZE as usize - SECTOR
            || in_sector >= SECTOR
            || data.is_empty()
            || data.len() > SECTOR - in_sector
        {
            return Err(Status::Storage);
        }
        let physical = APP_OFFSET + slot_sector as u32;
        self.scratch.copy_from_slice(xip(physical, SECTOR));
        let erase_required = data
            .iter()
            .zip(&self.scratch[in_sector..])
            .any(|(&new, &old)| old & new != new);
        self.scratch[in_sector..in_sector + data.len()].copy_from_slice(data);

        let mut first = in_sector / PAGE * PAGE;
        let mut end = (in_sector + data.len()).div_ceil(PAGE) * PAGE;
        if erase_required {
            erase_flash(physical, SECTOR)?;
            first = 0;
            end = SECTOR;
        }
        for page in (first..end).step_by(PAGE) {
            program_flash(physical + page as u32, &self.scratch[page..page + PAGE])?;
        }
        Ok(())
    }

    /// Persist the manifest and a matching commit record in the META sector.
    fn write_journal<C: CryptoPort>(&mut self, crypto: &C, manifest: &[u8]) -> Result<(), Status> {
        let id = package_id(crypto, manifest)?;
        let mut journal = [0u8; JOURNAL_SIZE];
        journal::encode_journal(manifest, &mut journal)?;
        self.scratch.fill(0xff);
        self.scratch[..JOURNAL_SIZE].copy_from_slice(&journal);
        erase_flash(META_OFFSET, SECTOR)?;
        program_flash(META_OFFSET, &self.scratch[..JOURNAL_PROGRAM_SIZE])?;

        self.scratch[..PAGE].fill(0xff);
        self.scratch[..COMMIT_SIZE].copy_from_slice(&journal::encode_commit(&id));
        let result = program_flash(META_OFFSET + COMMIT_OFFSET as u32, &self.scratch[..PAGE]);
        self.scratch.fill(0);
        result
    }

    /// Read the journal into `manifest`; returns the state, its length and the committed package ID.
    pub fn read_meta<C: CryptoPort>(
        crypto: &C,
        manifest: &mut [u8; suf2_receiver::MAX_MANIFEST_SIZE],
    ) -> Result<(MetaState, usize), Status> {
        let mut journal = [0u8; JOURNAL_SIZE];
        journal.copy_from_slice(xip(META_OFFSET, JOURNAL_SIZE));
        let Some(length) = journal::decode_journal(&journal) else {
            return Ok((MetaState::Empty, 0));
        };
        manifest[..length].copy_from_slice(&journal[12..12 + length]);
        let mut commit = [0u8; COMMIT_SIZE];
        commit.copy_from_slice(xip(META_OFFSET + COMMIT_OFFSET as u32, COMMIT_SIZE));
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
        buf.copy_from_slice(xip(APP_OFFSET + offset, buf.len()));
        Ok(())
    }
}

impl Staging for FlashStore {
    fn begin(&mut self) -> Result<(), Status> {
        erase_flash(META_OFFSET, SECTOR)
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
            self.update_sector(sector, in_sector, &data[done..done + n])?;
            done += n;
        }
        Ok(())
    }
}

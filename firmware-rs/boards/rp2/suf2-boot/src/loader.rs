// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Loader state shared by the USB glue and the main loop, like `main.c` in the C demo.

use core::fmt::{self, Write};

use crate::port::RustCryptoPort;
use crate::update::journal::MetaState;
use crate::update::{
    Collector, Phase as CollectPhase, Policy, SectorResult, Target, PACKAGE_ID_SIZE,
};
use suf2_receiver::disk::DiskRenderer;
use suf2_receiver::port::disk::DiskWritePort;
use suf2_receiver::{Status, BLOCK_SIZE, DISK_SECTOR_COUNT};

use crate::config::*;
use crate::flash::FlashStore;
use crate::keys::{Keys, HAS_DECRYPTION_KEY};

pub const POLICY: Policy = Policy {
    product_name: PRODUCT_NAME,
    family_id: FAMILY_ID,
    max_regions: suf2_receiver::MAX_REGIONS as u32,
    require_encryption: false,
    has_decryption_key: HAS_DECRYPTION_KEY,
};

pub const APP_BASE: u32 = FLASH_BASE + APP_OFFSET;

pub const TARGET: Target = Target {
    execution_base: APP_BASE,
    max_image_size: MAX_IMAGE_SIZE,
    region_alignment: REGION_ALIGNMENT,
};

pub const CRYPTO: RustCryptoPort = RustCryptoPort;
pub const KEYS: Keys = Keys {
    crypto: RustCryptoPort,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Waiting,
    Receiving,
    Committing,
    Failed,
}

/// The state that `STATUS.TXT` and `INFO_SUF2.TXT` describe.
#[derive(Clone, Copy)]
pub struct Texts {
    pub phase: Phase,
    pub received: u32,
    pub num_blocks: u32,
    pub last_error: Option<(Status, &'static str)>,
    pub entry_reason: &'static str,
    pub installed_id: Option<[u8; PACKAGE_ID_SIZE]>,
}

pub struct Loader {
    pub collector: Collector<MAX_PACKAGE_BLOCKS>,
    pub flash: FlashStore,
    pub texts: Texts,
    pub last_write_ms: u32,
    pub now_ms: u32,
    pub boot_meta: MetaState,
    write_buf: [u8; BLOCK_SIZE],
    write_used: usize,
    write_lba: u32,
}

impl Loader {
    pub const fn new() -> Self {
        Self {
            collector: Collector::new(POLICY, TARGET),
            flash: FlashStore::new(),
            texts: Texts {
                phase: Phase::Waiting,
                received: 0,
                num_blocks: 0,
                last_error: None,
                entry_reason: "",
                installed_id: None,
            },
            last_write_ms: 0,
            now_ms: 0,
            boot_meta: MetaState::Empty,
            write_buf: [0; BLOCK_SIZE],
            write_used: 0,
            write_lba: 0,
        }
    }

    /// Records the most recent error; it stays on STATUS.TXT until the next one.
    pub fn note_error(&mut self, location: &'static str, status: Status) {
        self.texts.last_error = Some((status, location));
    }

    pub fn fail(&mut self, location: &'static str, status: Status) {
        self.note_error(location, status);
        self.texts.phase = Phase::Failed;
    }

    pub fn session_restart(&mut self) {
        self.collector.reset();
        self.texts.phase = Phase::Waiting;
    }

    /// Host disconnected or ejected the drive: drop partial sectors and, unless committing, the package.
    pub fn on_unmount(&mut self) {
        self.write_used = 0;
        if self.texts.phase != Phase::Committing {
            self.session_restart();
        }
    }

    fn on_sector(&mut self, sector: &[u8; BLOCK_SIZE]) {
        let result = self
            .collector
            .write_sector(&CRYPTO, &KEYS, &mut self.flash, sector);
        if result == SectorResult::Ignored {
            return;
        }
        self.last_write_ms = self.now_ms;
        if result == SectorResult::Staged && self.texts.phase == Phase::Waiting {
            self.texts.phase = Phase::Receiving;
        }
        if self.collector.phase() == CollectPhase::Failed && self.texts.phase != Phase::Failed {
            let cause = self.collector.error().unwrap_or(Status::SessionFailed);
            self.fail("receive", cause);
        }
        self.texts.received = self.collector.received();
        self.texts.num_blocks = self.collector.num_blocks();
    }
}

/// Sectors must arrive whole, in order and from one LBA at a time.
impl DiskWritePort for Loader {
    fn disk_write(&mut self, lba: u32, offset: u32, buffer: &[u8]) -> Result<(), Status> {
        let size = buffer.len() as u64;
        if lba >= DISK_SECTOR_COUNT
            || u64::from(offset) + size > u64::from(DISK_SECTOR_COUNT - lba) * BLOCK_SIZE as u64
        {
            self.write_used = 0;
            return Err(Status::Argument);
        }
        let mut done = 0usize;
        while done < buffer.len() {
            let position = offset as usize + done;
            let within = position % BLOCK_SIZE;
            let sector_lba = lba + (position / BLOCK_SIZE) as u32;
            if within != self.write_used || (self.write_used != 0 && sector_lba != self.write_lba) {
                self.write_used = 0;
                return Err(Status::Argument);
            }
            self.write_lba = sector_lba;
            let n = (BLOCK_SIZE - within).min(buffer.len() - done);
            self.write_buf[within..within + n].copy_from_slice(&buffer[done..done + n]);
            done += n;
            self.write_used += n;
            if self.write_used == BLOCK_SIZE {
                self.write_used = 0;
                let sector = self.write_buf;
                self.on_sector(&sector);
            }
        }
        Ok(())
    }
}

struct Cursor<'a> {
    buf: &'a mut [u8],
    used: usize,
}

impl Write for Cursor<'_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        let end = self.used + text.len();
        if end > self.buf.len() {
            return Err(fmt::Error);
        }
        self.buf[self.used..end].copy_from_slice(text.as_bytes());
        self.used = end;
        Ok(())
    }
}

struct Hex<'a>(&'a [u8]);

impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

/// Renders the two generated files from the loader's current state.
pub struct Renderer {
    pub texts: Texts,
}

impl DiskRenderer for Renderer {
    fn info_text(&mut self, buf: &mut [u8]) -> usize {
        let size = buf.len();
        let mut out = Cursor { buf, used: 0 };
        let name = PRODUCT_NAME
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(PRODUCT_NAME.len());
        let product = core::str::from_utf8(&PRODUCT_NAME[..name]).unwrap_or("");
        let result = write!(
            out,
            "SUF2 loader {} for {} (Rust)\r\nProduct: {}\r\nFamily ID: 0x{:08x}\r\n\
             Application base: 0x{:08x}\r\nLargest image: {} bytes\r\nEncryption: {}\r\n\
             Trusted signing key ID: {}\r\n{}",
            env!("CARGO_PKG_VERSION"),
            BOARD_NAME,
            product,
            FAMILY_ID,
            APP_BASE,
            MAX_IMAGE_SIZE,
            if HAS_DECRYPTION_KEY {
                "AES-256-GCM packages accepted"
            } else {
                "no decryption keys, plaintext only"
            },
            SIGNING_KEY_ID,
            if PRODUCTION {
                ""
            } else {
                "DEVELOPMENT BUILD: not for production devices\r\n"
            },
        );
        if result.is_err() {
            size
        } else {
            out.used
        }
    }

    fn status_text(&mut self, buf: &mut [u8]) -> usize {
        let size = buf.len();
        let capacity = size.min(BLOCK_SIZE);
        let t = self.texts;
        let mut out = Cursor {
            buf: &mut buf[..capacity],
            used: 0,
        };
        let result = (|| -> fmt::Result {
            match t.phase {
                Phase::Waiting => write!(out, "Ready: copy a .suf2 file to this drive\r\n")?,
                Phase::Receiving => write!(
                    out,
                    "Receiving: {} of {} blocks\r\n",
                    t.received, t.num_blocks
                )?,
                Phase::Committing => write!(out, "Verifying and committing\r\n")?,
                Phase::Failed => write!(
                    out,
                    "Failed: copy the file again after the drive reappears\r\n"
                )?,
            }
            if let Some((status, location)) = t.last_error {
                write!(out, "Last error: {} during {}\r\n", status.name(), location)?;
            }
            write!(
                out,
                "Update mode reason: {}\r\nInstalled package: ",
                t.entry_reason
            )?;
            match &t.installed_id {
                Some(id) => write!(out, "{}\r\n", Hex(id)),
                None => write!(out, "none\r\n"),
            }
        })();
        if result.is_err() || out.used >= capacity {
            return size;
        }
        let used = out.used;
        buf[used..capacity - 1].fill(b' ');
        buf[capacity - 1] = 0;
        capacity - 1
    }
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Experimental Rust SUF2 loader for WeAct STM32F411 Black Pill, mirroring the C demo's boot flow.
//!
//! Build-verified only; it has not been run on hardware.

#![no_std]
#![no_main]

#[path = "../../common/board.rs"]
mod board;
mod flash;
mod handoff;
#[path = "../../../rp2/suf2-boot/src/keys.rs"]
mod keys;
#[path = "../../../rp2/suf2-boot/src/loader.rs"]
mod loader;
mod port;
mod update;
#[path = "../../../rp2/suf2-boot/src/usb.rs"]
mod usb;

pub mod config {
    include!(concat!(env!("OUT_DIR"), "/config.rs"));
}

use core::ptr::{read_volatile, write_volatile};

use crate::update::journal::MetaState;
use crate::update::{package_id, verify_installed, Phase as CollectPhase};
use cortex_m_rt::entry;
use panic_halt as _;
use static_cell::StaticCell;
use suf2_receiver::disk::Disk;
use suf2_receiver::MAX_MANIFEST_SIZE;
use synopsys_usb_otg::{UsbBus, UsbPeripheral};
use usb_device::bus::UsbBusAllocator;
use usb_device::device::{StringDescriptors, UsbDeviceBuilder, UsbDeviceState, UsbVidPid};

use board::Led;
use config::*;
use flash::FlashStore;
use loader::{Loader, Phase, Renderer, CRYPTO, KEYS, POLICY, TARGET};

const BUTTON_DEBOUNCE_MS: u32 = 30;
const FAILURE_QUIET_MS: u32 = 1000;
const REENUMERATE_MS: u32 = 250;
const USB_SERIAL: &str = "SUF2-BLACKPILL";
const OTG_FS_BASE: u32 = 0x5000_0000;
const OTG_DCTL: *mut u32 = (OTG_FS_BASE + 0x804) as *mut u32;
const DCTL_SDIS: u32 = 1 << 1;

pub struct OtgFs;

// SAFETY: OTG_FS is the single full-speed controller at a fixed address, used only by this loader.
unsafe impl Sync for OtgFs {}
unsafe impl Send for OtgFs {}

// The FIFO size and endpoint count are taken from the reference manual and are unverified on hardware.
unsafe impl UsbPeripheral for OtgFs {
    const REGISTERS: *const () = OTG_FS_BASE as *const ();
    const HIGH_SPEED: bool = false;
    const FIFO_DEPTH_WORDS: usize = 320;
    const ENDPOINT_COUNT: usize = 4;

    fn enable() {
        board::usb_init();
    }

    fn ahb_frequency_hz(&self) -> u32 {
        board::CORE_CLOCK_HZ
    }
}

type UsbBusType = UsbBus<OtgFs>;

static LOADER: StaticCell<Loader> = StaticCell::new();
static USB_ALLOC: StaticCell<UsbBusAllocator<UsbBusType>> = StaticCell::new();
static EP_MEMORY: StaticCell<[u32; 320]> = StaticCell::new();
static SCSI_BUFFER: StaticCell<[u8; 512]> = StaticCell::new();

fn set_connected(connected: bool) {
    // SAFETY: only the soft-disconnect bit of the device control register is changed.
    unsafe {
        let dctl = read_volatile(OTG_DCTL);
        write_volatile(
            OTG_DCTL,
            if connected {
                dctl & !DCTL_SDIS
            } else {
                dctl | DCTL_SDIS
            },
        );
    }
}

/// Returns the reason to stay in update mode, or never returns when the application starts.
fn boot(loader: &mut Loader, requested: bool, button: bool) -> &'static str {
    let mut manifest = [0u8; MAX_MANIFEST_SIZE];
    let (state, length) = match FlashStore::read_meta(&CRYPTO, &mut manifest) {
        Ok(v) => v,
        Err(_) => return "the install record could not be read",
    };
    loader.boot_meta = state;
    match state {
        MetaState::Empty => "no application installed",
        MetaState::Pending => {
            let finished =
                loader
                    .flash
                    .commit(&CRYPTO, &KEYS, &manifest[..length], &POLICY, &TARGET);
            if finished.is_ok() {
                board::reset();
            }
            "an interrupted install could not be completed"
        }
        MetaState::Committed => {
            loader.texts.installed_id = package_id(&CRYPTO, &manifest[..length]).ok();
            if requested {
                return "requested by the application";
            }
            if button {
                return "KEY button held at reset";
            }
            let base = TARGET.execution_base;
            let verified = verify_installed(
                &CRYPTO,
                &KEYS,
                &manifest[..length],
                &POLICY,
                &TARGET,
                &loader.flash,
            );
            if verified.is_ok() && handoff::vector_table_ok(base, base, base + SLOT_SIZE) {
                handoff::jump(base);
            }
            "the installed application failed verification"
        }
    }
}

#[entry]
fn main() -> ! {
    board::init();
    let requested = board::take_update_request();
    let button = board::button_held(BUTTON_DEBOUNCE_MS);
    let loader = LOADER.init_with(Loader::new);
    let reason = boot(loader, requested, button);
    loader.texts.entry_reason = reason;

    let bus = USB_ALLOC.init(UsbBus::new(OtgFs, EP_MEMORY.init([0; 320])));
    let mut scsi = usb::new_class(bus, SCSI_BUFFER.init([0; 512]));
    let strings = StringDescriptors::default()
        .manufacturer(USB_MANUFACTURER)
        .product(USB_PRODUCT)
        .serial_number(USB_SERIAL);
    let mut device = UsbDeviceBuilder::new(bus, UsbVidPid(USB_VID, USB_PID))
        .strings(&[strings])
        .unwrap()
        .device_class(0)
        .build();
    let mut disk = Disk::new(Renderer {
        texts: loader.texts,
    });
    let mut transfer = usb::Transfer::default();

    let mut was_configured = false;
    loop {
        loader.now_ms = board::millis();
        let _ = device.poll(&mut [&mut scsi]);
        let _ = scsi.poll_command(|command| usb::handle(command, &mut disk, loader, &mut transfer));

        let configured = device.state() == UsbDeviceState::Configured;
        if was_configured && !configured {
            loader.on_unmount();
        }
        was_configured = configured;

        if loader.collector.phase() == CollectPhase::Complete
            && loader.texts.phase == Phase::Receiving
        {
            loader.texts.phase = Phase::Committing;
            let outcome =
                loader
                    .flash
                    .finish(&CRYPTO, &KEYS, &mut loader.collector, &POLICY, &TARGET);
            match outcome {
                Ok(()) => board::reset(),
                Err(cause) => {
                    loader.collector.abort(cause);
                    loader.fail("commit", cause);
                }
            }
        }

        if loader.texts.phase == Phase::Failed
            && loader.now_ms.wrapping_sub(loader.last_write_ms) >= FAILURE_QUIET_MS
        {
            set_connected(false);
            let start = board::millis();
            while board::millis().wrapping_sub(start) < REENUMERATE_MS {}
            loader.session_restart();
            transfer = usb::Transfer::default();
            set_connected(true);
        }

        disk.renderer_mut().texts = loader.texts;
        let t = loader.now_ms;
        let green = match loader.texts.phase {
            Phase::Receiving => (t / 64) & 1 == 1,
            _ => (t / 500) & 1 == 1,
        };
        board::led(Led::Green, green);
        board::led(
            Led::Red,
            loader.texts.phase == Phase::Failed && matches!((t / 100) % 10, 0 | 2),
        );
    }
}

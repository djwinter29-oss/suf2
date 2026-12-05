// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Experimental Rust SUF2 loader for RP2040 and RP2350, mirroring the C demo's boot flow.
//!
//! Build-verified only; it has not been run on hardware.

#![no_std]
#![no_main]

mod flash;
mod handoff;
mod keys;
mod loader;
mod port;
mod update;
mod usb;

pub mod config {
    include!(concat!(env!("OUT_DIR"), "/config.rs"));
}

use cortex_m::peripheral::SCB;
use panic_halt as _;
#[cfg(not(rp2350))]
use rp2040_hal as hal;
#[cfg(rp2350)]
use rp235x_hal as hal;

use crate::update::journal::MetaState;
use crate::update::{package_id, verify_installed, Phase as CollectPhase};
use hal::{clocks::init_clocks_and_plls, pac};
use static_cell::StaticCell;
use suf2_receiver::disk::Disk;
use suf2_receiver::MAX_MANIFEST_SIZE;
use usb_device::bus::UsbBusAllocator;
use usb_device::device::{StringDescriptors, UsbDeviceBuilder, UsbDeviceState, UsbVidPid};

use config::*;
use flash::FlashStore;
use loader::{Loader, Phase, Renderer, CRYPTO, KEYS, POLICY, TARGET};

#[cfg(rp2350)]
#[link_section = ".start_block"]
#[used]
pub static IMAGE_DEF: hal::block::ImageDef = hal::block::ImageDef::secure_exe();

#[cfg(not(rp2350))]
#[link_section = ".boot2"]
#[used]
pub static BOOT2: [u8; 256] = rp2040_boot2::BOOT_LOADER_W25Q080;

const XTAL_HZ: u32 = 12_000_000;
const UPDATE_REQUEST_MAGIC: u32 = 0x5355_4632;
const FAILURE_QUIET_MS: u32 = 1000;
const REENUMERATE_MS: u32 = 250;

type UsbBusType = hal::usb::UsbBus;

static LOADER: StaticCell<Loader> = StaticCell::new();
static USB_ALLOC: StaticCell<UsbBusAllocator<UsbBusType>> = StaticCell::new();
static SCSI_BUFFER: StaticCell<[u8; 512]> = StaticCell::new();

#[cfg(rp2350)]
use pac::USB as USB_REGS;
#[cfg(not(rp2350))]
use pac::USBCTRL_REGS as USB_REGS;

#[cfg(rp2350)]
const USB_SERIAL: &str = "SUF2-RP2350";
#[cfg(not(rp2350))]
const USB_SERIAL: &str = "SUF2-RP2040";

fn take_update_request() -> bool {
    // SAFETY: the loader is the only code running; scratch registers survive a watchdog-less soft reset.
    let wd = unsafe { &*pac::WATCHDOG::ptr() };
    let (a, b) = (wd.scratch0().read().bits(), wd.scratch1().read().bits());
    wd.scratch0().write(|w| unsafe { w.bits(0) });
    wd.scratch1().write(|w| unsafe { w.bits(0) });
    a == UPDATE_REQUEST_MAGIC && b == !UPDATE_REQUEST_MAGIC
}

fn set_pullup(on: bool) {
    // SAFETY: only the USB pull-up is toggled; the controller is owned by this loader.
    unsafe {
        (*USB_REGS::ptr())
            .sie_ctrl()
            .modify(|_, w| w.pullup_en().bit(on))
    };
}

/// Returns the reason to stay in update mode, or never returns when the application starts.
fn boot(loader: &mut Loader, requested: bool) -> &'static str {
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
                SCB::sys_reset();
            }
            "an interrupted install could not be completed"
        }
        MetaState::Committed => {
            loader.texts.installed_id = package_id(&CRYPTO, &manifest[..length]).ok();
            if requested {
                return "requested by the application";
            }
            let verified = verify_installed(
                &CRYPTO,
                &KEYS,
                &manifest[..length],
                &POLICY,
                &TARGET,
                &loader.flash,
            );
            if verified.is_ok()
                && handoff::vector_table_ok(
                    TARGET.execution_base,
                    TARGET.execution_base,
                    TARGET.execution_base + SLOT_SIZE,
                )
            {
                handoff::jump(TARGET.execution_base);
            }
            "the installed application failed verification"
        }
    }
}

#[hal::entry]
fn main() -> ! {
    let mut pac = pac::Peripherals::take().unwrap();
    let mut watchdog = hal::Watchdog::new(pac.WATCHDOG);
    let requested = take_update_request();
    let loader = LOADER.init_with(Loader::new);
    let reason = boot(loader, requested);
    loader.texts.entry_reason = reason;

    let clocks = init_clocks_and_plls(
        XTAL_HZ,
        pac.XOSC,
        pac.CLOCKS,
        pac.PLL_SYS,
        pac.PLL_USB,
        &mut pac.RESETS,
        &mut watchdog,
    )
    .ok()
    .unwrap();
    #[cfg(rp2350)]
    let timer = hal::Timer::new_timer0(pac.TIMER0, &mut pac.RESETS, &clocks);
    #[cfg(not(rp2350))]
    let timer = hal::Timer::new(pac.TIMER, &mut pac.RESETS, &clocks);
    let sio = hal::Sio::new(pac.SIO);
    let pins = hal::gpio::Pins::new(
        pac.IO_BANK0,
        pac.PADS_BANK0,
        sio.gpio_bank0,
        &mut pac.RESETS,
    );
    let mut led = pins.gpio25.into_push_pull_output();

    let bus = USB_ALLOC.init(UsbBusAllocator::new(hal::usb::UsbBus::new(
        #[cfg(rp2350)]
        pac.USB,
        #[cfg(not(rp2350))]
        pac.USBCTRL_REGS,
        #[cfg(rp2350)]
        pac.USB_DPRAM,
        #[cfg(not(rp2350))]
        pac.USBCTRL_DPRAM,
        clocks.usb_clock,
        true,
        &mut pac.RESETS,
    )));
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

    use embedded_hal::digital::OutputPin;
    let ms = || (timer.get_counter().ticks() / 1000) as u32;
    let mut was_configured = false;
    loop {
        loader.now_ms = ms();
        if device.poll(&mut [&mut scsi]) {
            // Class traffic is serviced below.
        }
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
                Ok(()) => SCB::sys_reset(),
                Err(cause) => {
                    loader.collector.abort(cause);
                    loader.fail("commit", cause);
                }
            }
        }

        if loader.texts.phase == Phase::Failed
            && loader.now_ms.wrapping_sub(loader.last_write_ms) >= FAILURE_QUIET_MS
        {
            set_pullup(false);
            let start = ms();
            while ms().wrapping_sub(start) < REENUMERATE_MS {}
            loader.session_restart();
            transfer = usb::Transfer::default();
            set_pullup(true);
        }

        disk.renderer_mut().texts = loader.texts;
        let t = loader.now_ms;
        let on = match loader.texts.phase {
            Phase::Receiving => (t / 64) & 1 == 1,
            Phase::Failed => matches!((t / 100) % 10, 0 | 2),
            _ => (t / 500) & 1 == 1,
        };
        let _ = if on { led.set_high() } else { led.set_low() };
    }
}

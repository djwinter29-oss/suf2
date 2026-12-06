// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Example application for the Rust SUF2 loader: blinks the LED and reboots
//! into update mode when BOOTSEL is held for a second.

#![no_std]
#![no_main]

use cortex_m::peripheral::SCB;
use embedded_hal::delay::DelayNs;
use embedded_hal::digital::OutputPin;
use panic_halt as _;
#[cfg(not(rp2350))]
use rp2040_hal as hal;
#[cfg(rp2350)]
use rp235x_hal as hal;

/// One-shot update request: watchdog scratch[0] magic, scratch[1] inverse.
const UPDATE_REQUEST_MAGIC: u32 = 0x5355_4632;
const XTAL_FREQ_HZ: u32 = 12_000_000;
const BOOTSEL_HOLD_MS: u32 = 1000;
// OEOVER sits at bits 13:12 on RP2040 but 15:14 on RP2350 (OUTOVER is 13:12 there).
#[cfg(rp2350)]
const IO_QSPI_SS_CTRL_OEOVER_SHIFT: u32 = 14;
#[cfg(not(rp2350))]
const IO_QSPI_SS_CTRL_OEOVER_SHIFT: u32 = 12;
#[cfg(rp2350)]
const SIO_HI_IN_QSPI_CSN: u32 = 1 << 27;
#[cfg(not(rp2350))]
const SIO_HI_IN_QSPI_CSN: u32 = 1 << 1;

/// BOOTSEL is wired to flash CSn, so sample it from RAM with IRQs off.
#[inline(never)]
#[link_section = ".data.suf2_bootsel"]
fn bootsel_pressed() -> bool {
    critical_section::with(|_| {
        // SAFETY: briefly overrides the QSPI CSn output enable, then restores it.
        unsafe {
            let io = &*hal::pac::IO_QSPI::ptr();
            let ctrl = io.gpio_qspiss().gpio_ctrl();
            let normal = ctrl.read().bits();
            let forced = (normal & !(3 << IO_QSPI_SS_CTRL_OEOVER_SHIFT))
                | (2 << IO_QSPI_SS_CTRL_OEOVER_SHIFT);
            ctrl.write(|w| w.bits(forced));
            for _ in 0..1000 {
                core::hint::spin_loop();
            }
            let pressed =
                (*hal::pac::SIO::ptr()).gpio_hi_in().read().bits() & SIO_HI_IN_QSPI_CSN == 0;
            ctrl.write(|w| w.bits(normal));
            pressed
        }
    })
}

#[cfg(rp2350)]
type Timer = hal::Timer<hal::timer::CopyableTimer0>;
#[cfg(not(rp2350))]
type Timer = hal::Timer;

fn request_update(timer: &mut Timer) -> ! {
    while bootsel_pressed() {
        timer.delay_ms(20);
    }
    timer.delay_ms(50);
    cortex_m::interrupt::disable();
    // SAFETY: the loader reads these two registers once at boot.
    unsafe {
        let watchdog = &*hal::pac::WATCHDOG::ptr();
        watchdog.scratch0().write(|w| w.bits(UPDATE_REQUEST_MAGIC));
        watchdog.scratch1().write(|w| w.bits(!UPDATE_REQUEST_MAGIC));
    }
    SCB::sys_reset()
}

#[hal::entry]
fn main() -> ! {
    let mut pac = hal::pac::Peripherals::take().unwrap();
    let mut watchdog = hal::Watchdog::new(pac.WATCHDOG);
    let clocks = hal::clocks::init_clocks_and_plls(
        XTAL_FREQ_HZ,
        pac.XOSC,
        pac.CLOCKS,
        pac.PLL_SYS,
        pac.PLL_USB,
        &mut pac.RESETS,
        &mut watchdog,
    )
    .unwrap();
    #[cfg(rp2350)]
    let mut timer = hal::Timer::new_timer0(pac.TIMER0, &mut pac.RESETS, &clocks);
    #[cfg(not(rp2350))]
    let mut timer = hal::Timer::new(pac.TIMER, &mut pac.RESETS, &clocks);
    let sio = hal::Sio::new(pac.SIO);
    let pins = hal::gpio::Pins::new(
        pac.IO_BANK0,
        pac.PADS_BANK0,
        sio.gpio_bank0,
        &mut pac.RESETS,
    );
    let mut led = pins.gpio25.into_push_pull_output();

    let mut held_ms = 0;
    loop {
        led.set_high().ok();
        timer.delay_ms(25);
        led.set_low().ok();
        timer.delay_ms(25);
        if bootsel_pressed() {
            held_ms += 50;
            if held_ms >= BOOTSEL_HOLD_MS {
                request_update(&mut timer);
            }
        } else {
            held_ms = 0;
        }
    }
}

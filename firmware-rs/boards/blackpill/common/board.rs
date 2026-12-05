// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! WeAct STM32F411 Black Pill board helpers shared by the loader and the example app,
//! mirroring the C demo's `common/board.c`. Register-level, no HAL; the core
//! runs at 84 MHz from the 25 MHz crystal through the PLL.

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicU32, Ordering};

use cortex_m::peripheral::syst::SystClkSource;

pub const CORE_CLOCK_HZ: u32 = 84_000_000;
pub const UPDATE_REQUEST_MAGIC: u32 = 0x5355_4632;

const RCC: u32 = 0x4002_3800;
const RCC_CR: u32 = RCC;
const RCC_PLLCFGR: u32 = RCC + 0x04;
const RCC_CFGR: u32 = RCC + 0x08;
const RCC_AHB1RSTR: u32 = RCC + 0x10;
const RCC_AHB2RSTR: u32 = RCC + 0x14;
const RCC_APB1RSTR: u32 = RCC + 0x20;
const RCC_AHB1ENR: u32 = RCC + 0x30;
const RCC_AHB2ENR: u32 = RCC + 0x34;
const RCC_APB1ENR: u32 = RCC + 0x40;
const FLASH_ACR: u32 = 0x4002_3c00;
const PWR_CR: u32 = 0x4000_7000;
const RTC_BKP0R: u32 = 0x4000_2850;
const RTC_BKP1R: u32 = 0x4000_2854;
const USART2: u32 = 0x4000_4400;
const GPIOA: u32 = 0x4002_0000;
const GPIOC: u32 = 0x4002_0800;
const OTG_FS_GCCFG: u32 = 0x5000_0038;

const CONSOLE_BAUD: u32 = 115_200;
const CLOCK_TIMEOUT: u32 = 1_000_000;
const LED_PIN: u32 = 13; // PC13, active low
const BUTTON_PIN: u32 = 0; // PA0 KEY, pulled up, reads low while pressed

static TICKS_MS: AtomicU32 = AtomicU32::new(0);
static LED_STATES: AtomicU32 = AtomicU32::new(0);

fn read(addr: u32) -> u32 {
    // SAFETY: fixed, always-mapped peripheral register addresses of the STM32F411.
    unsafe { read_volatile(addr as *const u32) }
}

fn write(addr: u32, value: u32) {
    // SAFETY: as for `read`.
    unsafe { write_volatile(addr as *mut u32, value) }
}

fn modify(addr: u32, clear: u32, set: u32) {
    write(addr, (read(addr) & !clear) | set);
}

#[cortex_m_rt::exception]
fn SysTick() {
    TICKS_MS.fetch_add(1, Ordering::Relaxed);
}

pub fn millis() -> u32 {
    TICKS_MS.load(Ordering::Relaxed)
}

fn wait_for(addr: u32, mask: u32, expected: u32) -> bool {
    (0..CLOCK_TIMEOUT).any(|_| read(addr) & mask == expected)
}

fn gpio_mode(port: u32, pin: u32, mode: u32) {
    modify(port, 3 << (2 * pin), mode << (2 * pin));
}

fn gpio_alternate(port: u32, pin: u32, af: u32) {
    let afr = port + 0x20 + 4 * (pin / 8);
    let shift = 4 * (pin % 8);
    modify(afr, 15 << shift, af << shift);
    gpio_mode(port, pin, 2);
}

/// The board has one LED; the loader's states share it, so it is lit while any is on.
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub enum Led {
    Green,
    Yellow,
    Red,
}

/// 84 MHz from the 25 MHz HSE: PLLM 25, PLLN 336, PLLP /4, PLLQ 7 for the 48 MHz USB clock.
fn clock_init() -> bool {
    modify(RCC_CR, 0, 1 << 16);
    if !wait_for(RCC_CR, 1 << 17, 1 << 17) {
        return false;
    }
    write(FLASH_ACR, (1 << 8) | (1 << 9) | (1 << 10) | 2);
    // APB1 /2 while still on HSI
    modify(RCC_CFGR, 0xf0 | (7 << 10) | (7 << 13) | 3, 0b100 << 10);
    write(
        RCC_PLLCFGR,
        25 | (336 << 6) | (1 << 22) | (1 << 16) | (7 << 24),
    );
    modify(RCC_CR, 0, 1 << 24);
    if !wait_for(RCC_CR, 1 << 25, 1 << 25) {
        return false;
    }
    modify(RCC_CFGR, 3, 2);
    wait_for(RCC_CFGR, 0xc, 0x8)
}

/// Clock, LED, KEY button and a 1 ms SysTick.
pub fn init() {
    modify(RCC_AHB1ENR, 0, (1 << 0) | (1 << 2));
    read(RCC_AHB1ENR);
    write(GPIOC + 0x18, 1 << LED_PIN);
    LED_STATES.store(0, Ordering::Relaxed);
    gpio_mode(GPIOC, LED_PIN, 1);
    gpio_mode(GPIOA, BUTTON_PIN, 0);
    modify(GPIOA + 0x0c, 3 << (2 * BUTTON_PIN), 1 << (2 * BUTTON_PIN));

    if !clock_init() {
        led(Led::Red, true);
        loop {
            cortex_m::asm::wfi();
        }
    }

    // SAFETY: the loader and the app each own the core peripherals once running.
    let mut core = unsafe { cortex_m::Peripherals::steal() };
    core.SYST.set_clock_source(SystClkSource::Core);
    core.SYST.set_reload(CORE_CLOCK_HZ / 1000 - 1);
    core.SYST.clear_current();
    core.SYST.enable_interrupt();
    core.SYST.enable_counter();
}

/// USB pins and the OTG_FS clock. VBUS is not routed to PA9 on Black Pill V2.
#[allow(dead_code)]
pub fn usb_init() {
    modify(RCC_AHB1ENR, 0, 1 << 0);
    modify(RCC_AHB2ENR, 0, 1 << 7);
    read(RCC_AHB2ENR);
    for pin in 11..=12 {
        modify(GPIOA + 0x08, 0, 3 << (2 * pin));
        modify(GPIOA + 0x0c, 3 << (2 * pin), 0);
        gpio_alternate(GPIOA, pin, 10);
    }
    modify(OTG_FS_GCCFG, (1 << 18) | (1 << 19), (1 << 16) | (1 << 21));
}

/// Undo `init` before handing the CPU to an application.
#[allow(dead_code)]
pub fn deinit() {
    // SAFETY: the loader is the only code running.
    let mut core = unsafe { cortex_m::Peripherals::steal() };
    core.SYST.disable_counter();
    core.SYST.disable_interrupt();
    cortex_m::peripheral::SCB::clear_pendst();
    modify(RCC_AHB2RSTR, 0, 1 << 7);
    modify(RCC_AHB2RSTR, 1 << 7, 0);
    modify(RCC_AHB2ENR, 1 << 7, 0);
    modify(RCC_APB1RSTR, 0, 1 << 17);
    modify(RCC_APB1RSTR, 1 << 17, 0);
    modify(RCC_APB1ENR, 1 << 17, 0);
    modify(RCC_AHB1RSTR, 0, (1 << 0) | (1 << 2));
    modify(RCC_AHB1RSTR, (1 << 0) | (1 << 2), 0);
    modify(RCC_AHB1ENR, (1 << 0) | (1 << 2), 0);
}

pub fn led(led: Led, on: bool) {
    let bit = 1 << led as u32;
    let states = if on {
        LED_STATES.fetch_or(bit, Ordering::Relaxed) | bit
    } else {
        LED_STATES.fetch_and(!bit, Ordering::Relaxed) & !bit
    };
    write(
        GPIOC + 0x18,
        1 << (LED_PIN + if states != 0 { 16 } else { 0 }),
    );
}

pub fn button_pressed() -> bool {
    read(GPIOA + 0x10) >> BUTTON_PIN & 1 == 0
}

/// True when the button stays pressed for `ms` milliseconds; returns early on release.
pub fn button_held(ms: u32) -> bool {
    let start = millis();
    loop {
        if !button_pressed() {
            return false;
        }
        if millis().wrapping_sub(start) >= ms {
            return true;
        }
    }
}

/// USART2 on PA2 (TX) and PA3 (RX), 115200 8N1.
#[allow(dead_code)]
pub fn console_init() {
    modify(RCC_AHB1ENR, 0, 1 << 0);
    modify(RCC_APB1ENR, 0, 1 << 17);
    read(RCC_APB1ENR);
    gpio_alternate(GPIOA, 2, 7);
    gpio_alternate(GPIOA, 3, 7);
    write(USART2 + 0x0c, 0);
    // APB1 runs at half the core clock
    write(
        USART2 + 0x08,
        (CORE_CLOCK_HZ / 2 + CONSOLE_BAUD / 2) / CONSOLE_BAUD,
    );
    write(USART2 + 0x0c, (1 << 13) | (1 << 3) | (1 << 2));
}

#[allow(dead_code)]
pub fn console_write(text: &str) {
    let wait_txe = || while read(USART2) & 0x80 == 0 {};
    for byte in text.bytes() {
        if byte == b'\n' {
            wait_txe();
            write(USART2 + 0x04, u32::from(b'\r'));
        }
        wait_txe();
        write(USART2 + 0x04, u32::from(byte));
    }
    while read(USART2) & 0x40 == 0 {}
}

/// Returns `None` when no character is waiting.
#[allow(dead_code)]
pub fn console_getc() -> Option<u8> {
    if read(USART2) & 0x8 != 0 {
        read(USART2 + 0x04);
    }
    (read(USART2) & 0x20 != 0).then(|| (read(USART2 + 0x04) & 0xff) as u8)
}

fn backup_access(enable: bool) {
    modify(RCC_APB1ENR, 0, 1 << 28);
    read(RCC_APB1ENR);
    if enable {
        modify(PWR_CR, 0, 1 << 8);
        while read(PWR_CR) & (1 << 8) == 0 {}
    } else {
        modify(PWR_CR, 1 << 8, 0);
    }
}

/// One-shot update request kept in RTC backup registers across a reset.
#[allow(dead_code)]
pub fn request_update() {
    backup_access(true);
    write(RTC_BKP0R, UPDATE_REQUEST_MAGIC);
    write(RTC_BKP1R, !UPDATE_REQUEST_MAGIC);
    backup_access(false);
}

#[allow(dead_code)]
pub fn take_update_request() -> bool {
    backup_access(true);
    let requested =
        read(RTC_BKP0R) == UPDATE_REQUEST_MAGIC && read(RTC_BKP1R) == !UPDATE_REQUEST_MAGIC;
    write(RTC_BKP0R, 0);
    write(RTC_BKP1R, 0);
    backup_access(false);
    requested
}

pub fn reset() -> ! {
    cortex_m::peripheral::SCB::sys_reset()
}

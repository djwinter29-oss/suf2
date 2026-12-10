// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! NUCLEO-H753ZI board helpers shared by the loader and the example app,
//! mirroring the C demo's `common/board.c`. Register-level, no HAL; the core
//! runs from the 64 MHz HSI that reset leaves selected.

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicU32, Ordering};

use cortex_m::peripheral::syst::SystClkSource;

pub const CORE_CLOCK_HZ: u32 = 64_000_000;
pub const UPDATE_REQUEST_MAGIC: u32 = 0x5355_4632;

const RCC: u32 = 0x5802_4400;
const RCC_CR: u32 = RCC;
const RCC_D2CCIP2R: u32 = RCC + 0x54;
const RCC_AHB4RSTR: u32 = RCC + 0x88;
const RCC_APB1LRSTR: u32 = RCC + 0x90;
const RCC_AHB1ENR: u32 = RCC + 0xd8;
const RCC_AHB4ENR: u32 = RCC + 0xe0;
const RCC_APB1LENR: u32 = RCC + 0xe8;
const RCC_APB1HENR: u32 = RCC + 0xec;
const RCC_APB4ENR: u32 = RCC + 0xf4;
const PWR_CR1: u32 = 0x5802_4800;
const PWR_CR3: u32 = 0x5802_480c;
const CRS_CR: u32 = 0x4000_8400;
const CRS_CFGR: u32 = 0x4000_8404;
const OTG_FS_GUSBCFG: u32 = 0x4008_000c;
const OTG_FS_GCCFG: u32 = 0x4008_0038;
const RTC_BKP0R: u32 = 0x5800_4050;
const RTC_BKP1R: u32 = 0x5800_4054;
const USART3: u32 = 0x4000_4800;
const GPIOA: u32 = 0x5802_0000;
const GPIOB: u32 = 0x5802_0400;
const GPIOC: u32 = 0x5802_0800;
const GPIOD: u32 = 0x5802_0c00;
const GPIOE: u32 = 0x5802_1000;

const GPIO_CLOCKS: u32 = 0b11110; // GPIOB..GPIOE
const CONSOLE_BAUD: u32 = 115_200;

static TICKS_MS: AtomicU32 = AtomicU32::new(0);

fn read(addr: u32) -> u32 {
    // SAFETY: fixed, always-mapped peripheral register addresses of the STM32H753.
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

fn gpio_mode(port: u32, pin: u32, mode: u32) {
    modify(port, 3 << (2 * pin), mode << (2 * pin));
}

fn gpio_alternate(port: u32, pin: u32, af: u32) {
    let afr = port + 0x20 + 4 * (pin / 8);
    let shift = 4 * (pin % 8);
    modify(afr, 15 << shift, af << shift);
    gpio_mode(port, pin, 2);
}

#[derive(Clone, Copy)]
pub enum Led {
    Green,
    Yellow,
    Red,
}

impl Led {
    const ALL: [Led; 3] = [Led::Green, Led::Yellow, Led::Red];

    fn pin(self) -> (u32, u32) {
        match self {
            Led::Green => (GPIOB, 0),
            Led::Yellow => (GPIOE, 1),
            Led::Red => (GPIOB, 14),
        }
    }
}

const BUTTON_PIN: u32 = 13; // PC13, B1 reads high while pressed

/// LEDs, the user button and a 1 ms SysTick.
pub fn init() {
    modify(RCC_AHB4ENR, 0, GPIO_CLOCKS);
    read(RCC_AHB4ENR);
    for led in Led::ALL {
        let (port, pin) = led.pin();
        write(port + 0x18, 1 << (pin + 16));
        gpio_mode(port, pin, 1);
    }
    gpio_mode(GPIOC, BUTTON_PIN, 0);

    // SAFETY: the loader and the app each own the core peripherals once running.
    let mut core = unsafe { cortex_m::Peripherals::steal() };
    core.SYST.set_clock_source(SystClkSource::Core);
    core.SYST.set_reload(CORE_CLOCK_HZ / 1000 - 1);
    core.SYST.clear_current();
    core.SYST.enable_interrupt();
    core.SYST.enable_counter();
}

/// 48 MHz HSI48 with CRS trimming, USB pins and the OTG_FS clock.
#[allow(dead_code)]
pub fn usb_init() {
    modify(RCC_CR, 0, 1 << 12);
    while read(RCC_CR) & (1 << 13) == 0 {}
    modify(RCC_D2CCIP2R, 0, 0x3 << 20);
    modify(RCC_APB1HENR, 0, 1 << 1);
    read(RCC_APB1HENR);
    modify(CRS_CFGR, 0x3000_0000, 0x2000_0000);
    modify(CRS_CR, 0, (1 << 6) | (1 << 5));

    modify(PWR_CR3, 0, 1 << 24);
    while read(PWR_CR3) & (1 << 26) == 0 {}

    modify(RCC_AHB4ENR, 0, 1);
    read(RCC_AHB4ENR);
    for pin in 11..=12 {
        modify(GPIOA + 0x08, 0, 3 << (2 * pin));
        gpio_alternate(GPIOA, pin, 10);
    }
    gpio_mode(GPIOA, 9, 0);

    modify(RCC_AHB1ENR, 0, 1 << 27);
    read(RCC_AHB1ENR);

    // The core soft reset in the USB driver never completes unless the on-chip
    // FS PHY is selected (GUSBCFG.PHYSEL) and enabled (GCCFG.PWRDWN) first, as in the C loader's TinyUSB.
    modify(OTG_FS_GUSBCFG, 0, 1 << 6);
    modify(OTG_FS_GCCFG, 0, 1 << 16);
}

/// Undo `init` before handing the CPU to an application.
#[allow(dead_code)]
pub fn deinit() {
    // SAFETY: the loader is the only code running.
    let mut core = unsafe { cortex_m::Peripherals::steal() };
    core.SYST.disable_counter();
    core.SYST.disable_interrupt();
    cortex_m::peripheral::SCB::clear_pendst();
    modify(RCC_AHB4RSTR, 0, GPIO_CLOCKS);
    modify(RCC_AHB4RSTR, GPIO_CLOCKS, 0);
    modify(RCC_AHB4ENR, GPIO_CLOCKS, 0);
    modify(RCC_APB1LRSTR, 0, 1 << 18);
    modify(RCC_APB1LRSTR, 1 << 18, 0);
    modify(RCC_APB1LENR, 1 << 18, 0);
}

pub fn led(led: Led, on: bool) {
    let (port, pin) = led.pin();
    write(port + 0x18, 1 << (pin + if on { 0 } else { 16 }));
}

pub fn button_pressed() -> bool {
    read(GPIOC + 0x10) >> BUTTON_PIN & 1 != 0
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

/// ST-LINK virtual COM port on USART3 (PD8 TX, PD9 RX), 115200 8N1.
#[allow(dead_code)]
pub fn console_init() {
    modify(RCC_AHB4ENR, 0, 1 << 3);
    modify(RCC_APB1LENR, 0, 1 << 18);
    read(RCC_APB1LENR);
    gpio_alternate(GPIOD, 8, 7);
    gpio_alternate(GPIOD, 9, 7);
    write(USART3, 0);
    write(
        USART3 + 0x0c,
        (CORE_CLOCK_HZ + CONSOLE_BAUD / 2) / CONSOLE_BAUD,
    );
    write(USART3, (1 << 3) | (1 << 2) | 1);
}

#[allow(dead_code)]
pub fn console_write(text: &str) {
    let wait_txe = || while read(USART3 + 0x1c) & 0x80 == 0 {};
    for byte in text.bytes() {
        if byte == b'\n' {
            wait_txe();
            write(USART3 + 0x28, u32::from(b'\r'));
        }
        wait_txe();
        write(USART3 + 0x28, u32::from(byte));
    }
    while read(USART3 + 0x1c) & 0x40 == 0 {}
}

/// Returns `None` when no character is waiting.
#[allow(dead_code)]
pub fn console_getc() -> Option<u8> {
    if read(USART3 + 0x1c) & 0x8 != 0 {
        write(USART3 + 0x20, 0x8);
    }
    (read(USART3 + 0x1c) & 0x20 != 0).then(|| (read(USART3 + 0x24) & 0xff) as u8)
}

fn backup_access(enable: bool) {
    if enable {
        modify(RCC_APB4ENR, 0, 1 << 16);
        read(RCC_APB4ENR);
        modify(PWR_CR1, 0, 1 << 8);
        while read(PWR_CR1) & (1 << 8) == 0 {}
    } else {
        modify(PWR_CR1, 1 << 8, 0);
        modify(RCC_APB4ENR, 1 << 16, 0);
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

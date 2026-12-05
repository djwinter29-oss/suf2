// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
#![no_std]
#![no_main]

use core::ptr::write_volatile;

use esp_hal::delay::Delay;
use esp_hal::gpio::{Input, InputConfig, Level, Pull};
use esp_hal::main;
use esp_hal::rmt::{PulseCode, Rmt, TxChannelConfig, TxChannelCreator};
use esp_hal::time::{Instant, Rate};
use esp_hal::uart::{Config as UartConfig, Uart};

esp_bootloader_esp_idf::esp_app_desc!();

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

const BLINK_INTERVAL_MS: u64 = 500;
const BOOT_HOLD_MS: u64 = 1000;

// The custom field of IDF's RTC retain structure. The structure sits at the
// top of RTC fast memory (24 bytes, 8-byte aligned) and the demo reserves an
// 8-byte custom area before its CRC, which does not cover it.
const REQUEST_ADDRESS: usize = 0x6010_0000 - 24 + 12;
const REQUEST_MAGIC: u32 = 0x5355_4632;

fn request_recovery(uart: &mut Uart<'_, esp_hal::Blocking>) -> ! {
    let _ = uart.write(b"Requesting SUF2 recovery\r\n");
    let words = [REQUEST_MAGIC, !REQUEST_MAGIC];
    for (index, word) in words.iter().enumerate() {
        // SAFETY: fixed RTC fast RAM reserved by the bootloader for this request.
        unsafe { write_volatile((REQUEST_ADDRESS as *mut u32).add(index), *word) };
    }
    esp_hal::system::software_reset()
}

fn millis() -> u64 {
    Instant::now().duration_since_epoch().as_millis()
}

// 10 MHz RMT ticks, matching the C demo's WS2812 timing.
fn pixel(level: u8) -> [PulseCode; 25] {
    let mut pulses = [PulseCode::end_marker(); 25];
    // GRB order, same level on all three channels.
    let mut index = 0;
    for _ in 0..3 {
        for bit in (0..8).rev() {
            pulses[index] = if level >> bit & 1 == 1 {
                PulseCode::new(Level::High, 8, Level::Low, 4)
            } else {
                PulseCode::new(Level::High, 4, Level::Low, 8)
            };
            index += 1;
        }
    }
    pulses
}

#[main]
fn main() -> ! {
    let peripherals = esp_hal::init(esp_hal::Config::default());

    let mut uart = Uart::new(peripherals.UART0, UartConfig::default())
        .unwrap()
        .with_rx(peripherals.GPIO44)
        .with_tx(peripherals.GPIO43);
    let button = Input::new(
        peripherals.GPIO0,
        InputConfig::default().with_pull(Pull::Up),
    );

    let rmt = Rmt::new(peripherals.RMT, Rate::from_mhz(80)).unwrap();
    let mut led = Some(
        rmt.channel0
            .configure_tx(&TxChannelConfig::default().with_clk_divider(8))
            .unwrap()
            .with_pin(peripherals.GPIO48),
    );

    let _ = uart.write(b"White/off WS2812 blink on GPIO 48\r\n");
    let _ = uart.write(b"Type u or hold BOOT for 1s while running to enter SUF2 recovery\r\n");

    let delay = Delay::new();
    let mut previous_blink = millis();
    let mut pressed_at = 0;
    let mut hold_active = false;
    let mut on = false;
    loop {
        let now = millis();
        let mut byte = [0u8; 1];
        if uart.read_ready() && matches!(uart.read(&mut byte), Ok(1)) && byte[0] == b'u' {
            request_recovery(&mut uart);
        }
        if button.is_low() {
            if !hold_active {
                pressed_at = now;
                hold_active = true;
            } else if now - pressed_at >= BOOT_HOLD_MS {
                let _ = uart.write(b"BOOT held; release to enter SUF2 recovery\r\n");
                while button.is_low() {
                    delay.delay_millis(20);
                }
                request_recovery(&mut uart);
            }
        } else {
            hold_active = false;
        }
        if now - previous_blink >= BLINK_INTERVAL_MS {
            on = !on;
            let pulses = pixel(if on { 48 } else { 0 });
            if let Some(channel) = led.take() {
                led = match channel.transmit(&pulses) {
                    Ok(transaction) => match transaction.wait() {
                        Ok(channel) | Err((_, channel)) => Some(channel),
                    },
                    Err((_, channel)) => Some(channel),
                };
            }
            previous_blink = now;
        }
        delay.delay_millis(20);
    }
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Example application for the Rust SUF2 loader on NUCLEO-H753ZI: blinks the
//! yellow LED and reboots into update mode when you type 'u' on the ST-LINK
//! virtual COM port or press the user button.

#![no_std]
#![no_main]

#[path = "../../common/board.rs"]
mod board;

use board::Led;
use cortex_m_rt::entry;
use panic_halt as _;

const BUTTON_DEBOUNCE_MS: u32 = 30;

fn request_update() -> ! {
    board::console_write("Rebooting into SUF2 update mode\n");
    cortex_m::interrupt::disable();
    board::request_update();
    board::reset()
}

#[entry]
fn main() -> ! {
    board::init();
    board::console_init();
    board::console_write("SUF2 blink example: type 'u' or press the blue button to update\n");

    let mut next = 0u32;
    let mut on = false;
    loop {
        if (board::millis().wrapping_sub(next) as i32) >= 0 {
            on = !on;
            board::led(Led::Yellow, on);
            next = board::millis().wrapping_add(250);
        }
        let key = board::console_getc();
        if matches!(key, Some(b'u' | b'U')) || board::button_held(BUTTON_DEBOUNCE_MS) {
            request_update();
        }
        if key.is_some() {
            board::console_write("SUF2 blink example: type 'u' to update\n");
        }
    }
}

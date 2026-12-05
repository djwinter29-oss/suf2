// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Application hand-off, mirroring the C demo's `app_handoff.c` for STM32F411.

use core::arch::asm;

use crate::board;

const SRAM: (u32, u32) = (0x2000_0000, 0x2002_0000);
const NVIC_ICER: *mut u32 = 0xE000_E180 as *mut u32;
const NVIC_ICPR: *mut u32 = 0xE000_E280 as *mut u32;
const NVIC_WORDS: usize = 3;
const SCB_VTOR: *mut u32 = 0xE000_ED08 as *mut u32;
const VTOR_ALIGNMENT: u32 = 0x200;

fn vectors(vtor: u32) -> (u32, u32) {
    // SAFETY: the caller passes an address inside memory-mapped flash.
    unsafe {
        let table = vtor as *const u32;
        (table.read(), table.add(1).read())
    }
}

/// The stack must top the SRAM, 8-byte aligned; the reset handler is a Thumb address in the slot.
pub fn vector_table_ok(vtor: u32, slot_start: u32, slot_end: u32) -> bool {
    let (sp, pc) = vectors(vtor);
    let sp_ok = sp & 7 == 0 && sp > SRAM.0 && sp <= SRAM.1;
    let pc_ok = pc & 1 != 0 && (pc & !1) >= slot_start && (pc & !1) < slot_end;
    vtor % VTOR_ALIGNMENT == 0 && sp_ok && pc_ok
}

/// Quiesce the loader's peripherals and interrupts and start the application.
pub fn jump(vtor: u32) -> ! {
    let (sp, pc) = vectors(vtor);
    cortex_m::interrupt::disable();
    board::deinit();
    // SAFETY: fixed Cortex-M system control addresses; the loader owns the core at this point.
    unsafe {
        for i in 0..NVIC_WORDS {
            NVIC_ICER.add(i).write_volatile(0xffff_ffff);
            NVIC_ICPR.add(i).write_volatile(0xffff_ffff);
        }
        SCB_VTOR.write_volatile(vtor);
        asm!("dsb", "isb", options(nostack, preserves_flags));
        asm!(
            "msr msp, {sp}",
            "cpsie i",
            "bx {pc}",
            sp = in(reg) sp,
            pc = in(reg) pc,
            options(noreturn)
        );
    }
}

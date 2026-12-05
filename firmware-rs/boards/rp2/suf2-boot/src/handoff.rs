// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

//! Application hand-off, mirroring the C demo's `app_handoff.c`.

use core::arch::asm;

const SRAM_BASE: u32 = 0x2000_0000;
#[cfg(rp2350)]
const SRAM_END: u32 = 0x2008_2000;
#[cfg(not(rp2350))]
const SRAM_END: u32 = 0x2004_2000;
const NVIC_ICER: *mut u32 = 0xE000_E180 as *mut u32;
const NVIC_ICPR: *mut u32 = 0xE000_E280 as *mut u32;
#[cfg(rp2350)]
const NVIC_WORDS: usize = 2;
#[cfg(not(rp2350))]
const NVIC_WORDS: usize = 1;
const SCB_VTOR: *mut u32 = 0xE000_ED08 as *mut u32;
const SYST_CSR: *mut u32 = 0xE000_E010 as *mut u32;

fn vectors(vtor: u32) -> (u32, u32) {
    // SAFETY: the caller passes an address inside memory-mapped flash.
    unsafe {
        let table = vtor as *const u32;
        (table.read(), table.add(1).read())
    }
}

/// The initial stack pointer must be word aligned RAM and the reset handler a Thumb address in the slot.
pub fn vector_table_ok(vtor: u32, slot_start: u32, slot_end: u32) -> bool {
    let (sp, pc) = vectors(vtor);
    let sp_ok = sp > SRAM_BASE && sp <= SRAM_END && sp & 3 == 0;
    let pc_ok = pc & 1 != 0 && (pc & !1) >= slot_start && (pc & !1) < slot_end;
    sp_ok && pc_ok
}

/// Quiesce the loader's interrupts and start the application.
pub fn jump(vtor: u32) -> ! {
    let (sp, pc) = vectors(vtor);
    cortex_m::interrupt::disable();
    // SAFETY: fixed Cortex-M system control addresses; the loader owns the core at this point.
    unsafe {
        SYST_CSR.write_volatile(0);
        for i in 0..NVIC_WORDS {
            NVIC_ICER.add(i).write_volatile(0xffff_ffff);
            NVIC_ICPR.add(i).write_volatile(0xffff_ffff);
        }
        SCB_VTOR.write_volatile(vtor);
        asm!("dsb", "isb", options(nostack, preserves_flags));
        // The loader's stack limit would fault the application's first push.
        #[cfg(rp2350)]
        asm!("msr msplim, {0}", in(reg) 0u32, options(nostack, preserves_flags));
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

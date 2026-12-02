// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
#include "app_handoff.h"

#include "board.h"

bool boot_vector_table_ok(uint32_t vtor, uint32_t slot_start, uint32_t slot_end)
{
    const uint32_t *vt = (const uint32_t *)vtor;
    uint32_t sp = vt[0], pc = vt[1];
    bool sp_ok = sp > 0x20000000u && sp <= 0x20020000u && (sp & 7u) == 0;
    bool pc_ok = (pc & 1u) && (pc & ~1u) >= slot_start && (pc & ~1u) < slot_end;
    return sp_ok && (vtor & 0x1ffu) == 0 && pc_ok;
}

void boot_jump(uint32_t vtor)
{
    const uint32_t *vt = (const uint32_t *)vtor;
    uint32_t sp = vt[0], pc = vt[1];

    __disable_irq();
    board_deinit();
    for (unsigned i = 0; i < sizeof NVIC->ICER / sizeof NVIC->ICER[0]; i++) {
        NVIC->ICER[i] = 0xffffffffu;
        NVIC->ICPR[i] = 0xffffffffu;
    }
    SCB->VTOR = vtor;
    __DSB();
    __ISB();
    __asm volatile("msr msp, %0\ncpsie i\nbx %1\n" : : "r"(sp), "r"(pc));
    __builtin_unreachable();
}

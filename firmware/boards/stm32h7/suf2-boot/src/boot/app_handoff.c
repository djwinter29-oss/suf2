// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
#include "app_handoff.h"

#include "board.h"

/* RAM an application may place its initial stack in: DTCM, AXI SRAM, SRAM1-3, SRAM4. */
static const struct {
    uint32_t start, end;
} stack_ram[] = {
    {0x20000000u, 0x20020000u},
    {0x24000000u, 0x24080000u},
    {0x30000000u, 0x30048000u},
    {0x38000000u, 0x38010000u},
};

bool boot_vector_table_ok(uint32_t vtor, uint32_t slot_start, uint32_t slot_end)
{
    const uint32_t *vt = (const uint32_t *)vtor;
    uint32_t sp = vt[0], pc = vt[1];
    bool sp_ok = false;
    for (unsigned i = 0; i < sizeof stack_ram / sizeof stack_ram[0]; i++) {
        if (sp > stack_ram[i].start && sp <= stack_ram[i].end && (sp & 7u) == 0) sp_ok = true;
    }
    bool pc_ok = (pc & 1u) && (pc & ~1u) >= slot_start && (pc & ~1u) < slot_end;
    return sp_ok && (vtor & 0x3ffu) == 0 && pc_ok;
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
    __asm volatile(
        "msr msp, %0\n"
        "cpsie i\n"
        "bx %1\n" ::"r"(sp), "r"(pc));
    __builtin_unreachable();
}

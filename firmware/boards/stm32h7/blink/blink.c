// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
/*
 * Example application for the SUF2 loader on NUCLEO-H753ZI: blinks the yellow
 * LED and, on the ST-LINK virtual COM port, reboots into update mode when you
 * type 'u'. Pressing the user button does the same.
 */
#include "board.h"
#include "suf2_board_config.h"

static void request_update(void)
{
    board_console_write("Rebooting into SUF2 update mode\n");
    __disable_irq();
    board_request_update();
    board_reset();
}

int main(void)
{
    board_init();
    board_console_init();
    board_console_write(SUF2_UPDATE_BUTTON ? "SUF2 blink example: type 'u' or press the blue button to update\n"
                                           : "SUF2 blink example: type 'u' to update\n");

    uint32_t next = 0;
    bool on = false;
    for (;;) {
        if ((int32_t)(board_millis() - next) >= 0) {
            board_led(BOARD_LED_YELLOW, on = !on);
            next = board_millis() + 250u;
        }
        int c = board_console_getc();
        bool button = SUF2_UPDATE_BUTTON && board_button_held(SUF2_UPDATE_BUTTON_DEBOUNCE_MS);
        if (c == 'u' || c == 'U' || button) request_update();
        if (c >= 0) board_console_write("SUF2 blink example: type 'u' to update\n");
    }
}

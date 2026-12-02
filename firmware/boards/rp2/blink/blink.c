// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
/*
 * Example application for the SUF2 loader: blinks the LED and, over USB
 * serial, reboots into update mode when you type 'u'.
 */
#include <stdio.h>

#include "pico/stdlib.h"
#include "hardware/sync.h"
#include "hardware/watchdog.h"
#include "suf2_board_config.h"

int main(void)
{
    stdio_init_all();
#ifdef PICO_DEFAULT_LED_PIN
    gpio_init(PICO_DEFAULT_LED_PIN);
    gpio_set_dir(PICO_DEFAULT_LED_PIN, GPIO_OUT);
#endif
    bool on = false;
    for (;;) {
#ifdef PICO_DEFAULT_LED_PIN
        gpio_put(PICO_DEFAULT_LED_PIN, on = !on);
#endif
        int c = getchar_timeout_us(250 * 1000);
        if (c == 'u' || c == 'U') {
            printf("Rebooting into SUF2 update mode\n");
            stdio_flush();
            sleep_ms(50);
            (void)save_and_disable_interrupts();
            watchdog_hw->scratch[0] = SUF2_UPDATE_REQUEST_MAGIC;
            watchdog_hw->scratch[1] = ~SUF2_UPDATE_REQUEST_MAGIC;
            watchdog_reboot(0, 0, 0);
            for (;;) __wfi();
        }
        if (c != PICO_ERROR_TIMEOUT) printf("SUF2 blink example: type 'u' to update\n");
    }
}

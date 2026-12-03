// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
/*
 * Example application for the SUF2 loader: blinks the LED and supports
 * update-mode requests over USB serial or with the BOOTSEL button.
 */
#include <stdio.h>

#include "pico/stdlib.h"
#include "hardware/gpio.h"
#include "hardware/regs/io_qspi.h"
#include "hardware/structs/ioqspi.h"
#include "hardware/structs/sio.h"
#include "hardware/sync.h"
#include "hardware/watchdog.h"
#include "suf2_board_config.h"

#define BOOTSEL_HOLD_MS 1000

static bool __no_inline_not_in_flash_func(bootsel_button_pressed)(void)
{
    const uint cs_pin_index = 1;
    uint32_t interrupt_state = save_and_disable_interrupts();

    // BOOTSEL is attached to flash CSn; sample it from SRAM with IRQs off.
    hw_write_masked(&ioqspi_hw->io[cs_pin_index].ctrl,
                    GPIO_OVERRIDE_LOW << IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_LSB,
                    IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_BITS);
    for (volatile uint32_t delay = 0; delay < 1000; ++delay) {
    }
#if PICO_RP2040
    const uint32_t cs_mask = 1u << 1;
#else
    const uint32_t cs_mask = SIO_GPIO_HI_IN_QSPI_CSN_BITS;
#endif
    bool pressed = (sio_hw->gpio_hi_in & cs_mask) == 0;
    hw_write_masked(&ioqspi_hw->io[cs_pin_index].ctrl,
                    GPIO_OVERRIDE_NORMAL << IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_LSB,
                    IO_QSPI_GPIO_QSPI_SS_CTRL_OEOVER_BITS);

    restore_interrupts(interrupt_state);
    return pressed;
}

static void request_update(void)
{
    bool bootsel_pressed = bootsel_button_pressed();
    printf(bootsel_pressed
           ? "Release BOOTSEL to reboot into SUF2 update mode\n"
           : "Rebooting into SUF2 update mode\n");
    stdio_flush();
    while (bootsel_pressed) {
        sleep_ms(20);
        bootsel_pressed = bootsel_button_pressed();
    }
    sleep_ms(50);
    (void)save_and_disable_interrupts();
    watchdog_hw->scratch[0] = SUF2_UPDATE_REQUEST_MAGIC;
    watchdog_hw->scratch[1] = ~SUF2_UPDATE_REQUEST_MAGIC;
    watchdog_reboot(0, 0, 0);
    for (;;) __wfi();
}

int main(void)
{
    stdio_init_all();
#ifdef PICO_DEFAULT_LED_PIN
    gpio_init(PICO_DEFAULT_LED_PIN);
    gpio_set_dir(PICO_DEFAULT_LED_PIN, GPIO_OUT);
#endif
    bool on = false;
    bool bootsel_hold_active = false;
    uint32_t bootsel_pressed_at_ms = 0;
    for (;;) {
#ifdef PICO_DEFAULT_LED_PIN
        gpio_put(PICO_DEFAULT_LED_PIN, on = !on);
#endif
        int c = getchar_timeout_us(250 * 1000);
        if (c == 'u' || c == 'U') {
            request_update();
        }

        uint32_t now_ms = to_ms_since_boot(get_absolute_time());
        if (bootsel_button_pressed()) {
            if (!bootsel_hold_active) {
                bootsel_pressed_at_ms = now_ms;
                bootsel_hold_active = true;
            } else if (now_ms - bootsel_pressed_at_ms >= BOOTSEL_HOLD_MS) {
                request_update();
            }
        } else {
            bootsel_hold_active = false;
        }
        if (c != PICO_ERROR_TIMEOUT)
            printf("SUF2 blink example: type 'u' or hold BOOTSEL for 1s to update\n");
    }
}

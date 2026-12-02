// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
/*
 * NUCLEO-H753ZI board helpers shared by the SUF2 loader and example apps.
 * Register-level, no HAL. The core runs from the 64 MHz HSI that SystemInit
 * leaves selected.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "stm32h7xx.h"

typedef enum { BOARD_LED_GREEN, BOARD_LED_YELLOW, BOARD_LED_RED, BOARD_LED_COUNT } board_led_t;

/* LEDs, user button and a 1 ms SysTick. */
void board_init(void);
void board_usb_init(void);

/* Undo board_init before handing the CPU to an application. */
void board_deinit(void);

uint32_t board_millis(void);
void board_led(board_led_t led, bool on);
bool board_button_pressed(void);
/* True when the button stays pressed for ms milliseconds; returns early on release. */
bool board_button_held(uint32_t ms);

/* ST-LINK virtual COM port on USART3 (PD8 TX, PD9 RX), 115200 8N1. */
void board_console_init(void);
void board_console_write(const char *text);
/* Returns -1 when no character is waiting. */
int board_console_getc(void);

/*
 * One-shot update request kept in RTC backup registers across a system reset.
 * The application sets it and resets; the loader takes (reads and clears) it.
 */
void board_request_update(void);
bool board_take_update_request(void);

void board_reset(void) __attribute__((noreturn));

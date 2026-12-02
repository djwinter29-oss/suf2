// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "stm32f4xx.h"

typedef enum { BOARD_LED_GREEN, BOARD_LED_YELLOW, BOARD_LED_RED, BOARD_LED_COUNT } board_led_t;

void board_init(void);
void board_usb_init(void);
void board_deinit(void);
uint32_t board_millis(void);
void board_led(board_led_t led, bool on);
bool board_button_pressed(void);
bool board_button_held(uint32_t ms);
void board_console_init(void);
void board_console_write(const char *text);
int board_console_getc(void);
void board_request_update(void);
bool board_take_update_request(void);
void board_reset(void) __attribute__((noreturn));

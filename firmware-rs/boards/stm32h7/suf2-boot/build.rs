// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

const BOARD_NAME: &str = "stm32h753";
const DEFAULT_PRODUCT: &str = "SUF2STM32H7";
const DEFAULT_FAMILY: u32 = 0x6db6_6082;
const DEFAULT_FLASH_SIZE: u32 = 0x20_0000;
const RAM_ORIGIN: u32 = 0x2400_0000; // AXI SRAM
const RAM_LENGTH: &str = "512K";

include!("../layout.rs");
include!("../loader_build.rs");

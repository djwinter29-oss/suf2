// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong

const BOARD_NAME: &str = "blackpill";
const DEFAULT_PRODUCT: &str = "BLACKPILL";
const DEFAULT_FAMILY: u32 = 0x6db6_6083;
const DEFAULT_FLASH_SIZE: u32 = 0x8_0000;
const RAM_ORIGIN: u32 = 0x2000_0000;
const RAM_LENGTH: &str = "128K";

include!("../../stm32h7/layout.rs");
include!("../../stm32h7/loader_build.rs");

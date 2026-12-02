// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
#pragma once

#include <stdbool.h>
#include <stdint.h>

bool boot_vector_table_ok(uint32_t vtor, uint32_t slot_start, uint32_t slot_end);
void boot_jump(uint32_t vtor) __attribute__((noreturn));

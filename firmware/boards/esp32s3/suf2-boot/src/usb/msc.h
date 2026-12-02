// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
#pragma once

#include "esp_err.h"
#include "suf2/suf2_disk.h"

esp_err_t suf2_usb_start(suf2_disk_t *disk, void (*receive)(const uint8_t *sector),
                         void (*unmount)(void));

void boot_disk_write_init(void (*receive)(const uint8_t *sector));
void boot_disk_write_reset(void);

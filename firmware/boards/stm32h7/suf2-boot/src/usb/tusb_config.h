// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
#pragma once

#define CFG_TUSB_RHPORT0_MODE OPT_MODE_DEVICE
#define CFG_TUD_ENABLED 1
#define CFG_TUSB_OS OPT_OS_NONE
/* NUCLEO-H753ZI user USB (CN13) is USB2 OTG_FS on rhport 0. */
#define BOARD_TUD_RHPORT 0

#define CFG_TUD_ENDPOINT0_SIZE 64
#define CFG_TUD_MSC 1
#define CFG_TUD_CDC 0
#define CFG_TUD_HID 0
#define CFG_TUD_MIDI 0
#define CFG_TUD_VENDOR 0

/* One full sector per callback keeps write handling simple. */
#define CFG_TUD_MSC_EP_BUFSIZE 512

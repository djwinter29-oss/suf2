// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
export const BLOCK_SIZE = 512;
export const MAGIC_START_0 = 0x0a324655;
export const MAGIC_START_1 = 0x9e5d5157;
export const MAGIC_END = 0x0ab16f30;
export const FLAG_FAMILY_ID = 0x2000;
export const SUF2_FAMILY = 0x1e0424ed;
export const PAYLOAD_OFFSET = 32;
export const END_MAGIC_OFFSET = BLOCK_SIZE - 4;
export const MAX_PAYLOAD = END_MAGIC_OFFSET - PAYLOAD_OFFSET;

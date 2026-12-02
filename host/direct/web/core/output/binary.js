// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
export function writeU32(view, offset, value) {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) throw new Error("Numeric package field is outside u32.");
  view.setUint32(offset, value, true);
}

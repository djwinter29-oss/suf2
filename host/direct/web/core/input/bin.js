// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import { bytesOf } from "./shared.js";
import { checkBase } from "./address.js";

export function parseBin(input, base) {
  checkBase(base);
  return [{ address: base, bytes: bytesOf(input) }];
}

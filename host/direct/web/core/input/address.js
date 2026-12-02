// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import { ADDRESS_LIMIT, fail } from "./shared.js";

export function parseAddress(text, name = "Address", exclusive = false) {
  if (typeof text !== "string" || !/^(?:0x[0-9a-f]+|[0-9]+)$/i.test(text.trim())) {
    fail(`${name} must be a decimal integer or hexadecimal integer prefixed with 0x.`);
  }
  const value = Number(text.trim());
  if (!Number.isSafeInteger(value) || value < 0 || value > (exclusive ? ADDRESS_LIMIT : ADDRESS_LIMIT - 1)) {
    fail(`${name} is outside the 32-bit address range.`);
  }
  return value;
}

export function parseFill(text) {
  if (typeof text !== "string" || !/^(?:0x)?[0-9a-f]{2}$/i.test(text.trim())) {
    fail("Fill byte must be exactly two hexadecimal digits, optionally prefixed with 0x.");
  }
  return Number.parseInt(text.trim().replace(/^0x/i, ""), 16);
}

export function checkBase(base) {
  if (!Number.isInteger(base) || base < 0 || base >= ADDRESS_LIMIT) fail("Base must be a 32-bit unsigned address.");
}

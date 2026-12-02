// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
export const P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

export function hex(bytes) {
  return Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
}

export function parseProductName(value) {
  if (typeof value !== "string" || value.length > 12 || !/^[\x20-\x7e]*$/.test(value)) {
    throw new Error("Product name must contain 0 to 12 printable ASCII characters.");
  }
  const encoded = new Uint8Array(12);
  encoded.set(new TextEncoder().encode(value));
  return encoded;
}

export function parseIdentifier(value, name = "Identifier", allowZero = false) {
  if (typeof value !== "string" || !/^(?:0x[0-9a-f]+|[0-9]+)$/i.test(value.trim())) {
    throw new Error(`${name} must be a decimal integer or 0x-prefixed hexadecimal integer.`);
  }
  const number = Number(value.trim());
  if (!Number.isSafeInteger(number) || number < (allowZero ? 0 : 1) || number > 0xffffffff) {
    throw new Error(`${name} must be ${allowZero ? "a" : "a nonzero"} u32 value.`);
  }
  return number;
}

export function parseTimestamp(value) {
  if (typeof value !== "string" || !/^(?:0x[0-9a-f]+|[0-9]+)$/i.test(value.trim())) {
    throw new Error("Timestamp must be a decimal integer or 0x-prefixed hexadecimal integer.");
  }
  const timestamp = BigInt(value.trim());
  if (timestamp < 0n || timestamp > 0xffffffffffffffffn) throw new Error("Timestamp is outside u64.");
  return timestamp;
}

export function parseCreator(value) {
  if (typeof value !== "string" || value.length > 15 || !/^[\x20-\x7e]*$/.test(value)) {
    throw new Error("Creator must contain 0 to 15 printable ASCII characters.");
  }
  const encoded = new Uint8Array(16);
  encoded.set(new TextEncoder().encode(value));
  return encoded;
}

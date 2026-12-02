// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import { ADDRESS_LIMIT, MAX_BYTES, MAX_HEX_SEGMENTS } from "../format/limits.js";

export { ADDRESS_LIMIT, MAX_BYTES, MAX_HEX_SEGMENTS };

export function fail(message) {
  throw new Error(message);
}

export function bytesOf(input) {
  const bytes = input instanceof ArrayBuffer ? new Uint8Array(input) : input;
  if (!(bytes instanceof Uint8Array)) fail("Input must be bytes.");
  if (!bytes.length || bytes.length > MAX_BYTES) fail("Input must be 1 byte to 16 MiB.");
  return bytes;
}

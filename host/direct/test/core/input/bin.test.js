// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import test from "node:test";
import assert from "node:assert/strict";
import { MAX_BYTES } from "../../../web/core/format/limits.js";
import { parseFirmware } from "../../../web/core/input/loader.js";

test("BIN address bounds and explicit fill behavior remain validated", () => {
  const bytes = new Uint8Array([1, 2]);
  assert.deepEqual(parseFirmware(bytes, { format: "bin", base: 0xfffffffe }), bytes);
  assert.deepEqual(parseFirmware(bytes, { format: "bin", base: 8, end: 12, fill: 255 }), new Uint8Array([1, 2, 255, 255]));
  assert.throws(() => parseFirmware(bytes, { format: "bin", base: 0xffffffff }), /segment/);
  assert.throws(() => parseFirmware(bytes, { format: "bin", base: 8, end: 9, fill: 0 }), /outside/);
  assert.throws(() => parseFirmware(new Uint8Array(), { format: "bin", base: 0 }), /1 byte/);
  assert.throws(() => parseFirmware(new Uint8Array(MAX_BYTES + 1), { format: "bin", base: 0 }), /16 MiB/);
  assert.throws(() => parseFirmware(bytes, { format: "raw", base: 0 }), /Select BIN/);
  assert.equal(parseFirmware(new Uint8Array(MAX_BYTES), { format: "bin", base: 0 }).length, MAX_BYTES);
});

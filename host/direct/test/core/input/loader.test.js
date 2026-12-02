// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import test from "node:test";
import assert from "node:assert/strict";
import { MAX_BYTES } from "../../../web/core/format/limits.js";
import { parseFirmware, parseFirmwareImage, parseFirmwareSegments } from "../../../web/core/input/loader.js";
import { record, eof, ihex } from "../../fixtures.js";
import { elfFixture, uf2Fixture, readHex } from "./fixtures.js";

test("sparse addressed input is retained without filling and adjacent bytes form maximal regions", () => {
  const input = ihex(
    record(0, 0x2002, [3, 4]),
    record(0, 0x1000, [1]),
    record(0, 0x1001, [2]),
    eof
  );
  const result = parseFirmwareSegments(input, { format: "hex" });
  assert.equal(result.base, 0x1000);
  assert.equal(result.totalBytes, 4);
  assert.equal(result.regions.length, 2);
  assert.deepEqual(result.regions, [
    { address: 0x1000, bytes: new Uint8Array([1, 2]) },
    { address: 0x2002, bytes: new Uint8Array([3, 4]) }
  ]);
  assert.throws(() => parseFirmwareSegments(ihex(
    record(0, 0x1000, [1, 2]), record(0, 0x1001, [2]), eof
  ), { format: "hex" }), /overlapping/);
  assert.throws(() => parseFirmwareSegments(new Uint8Array(MAX_BYTES + 1), { format: "bin", base: 0 }), /16 MiB/);
});

test("addressed firmware infers the lowest physical address without rebasing or using entry points", () => {
  const hexInput = ihex(
    record(4, 0, [0x08, 0]), record(0, 0x4002, [3]), record(0, 0x4000, [1, 2]),
    record(5, 0, [0x08, 0, 0x40, 1]), eof
  );
  for (const [input, format, expectedBase, expectedImage] of [
    [hexInput, "hex", 0x08004000, new Uint8Array([1, 2, 3])],
    [elfFixture(), "elf", 0x1000, new Uint8Array([0x11, 0x22, 0x33])],
    [elfFixture(true), "elf", 0x1000, new Uint8Array([0x11, 0x22, 0x33])],
    [uf2Fixture(), "uf2", 0x1000, new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8])]
  ]) {
    const { image, base } = parseFirmwareImage(input, { format });
    assert.equal(base, expectedBase);
    assert.deepEqual(image, expectedImage);
    assert.deepEqual(parseFirmware(input, { format }), expectedImage);
    assert.throws(() => parseFirmwareImage(input, { format, base: expectedBase - 1 }), /lowest/);
  }
  assert.throws(() => parseFirmwareImage(new Uint8Array([1]), { format: "bin" }), /Base/);
  assert.throws(() => parseFirmwareImage(ihex(eof), { format: "hex" }), /no file-backed/);
  for (const [input, format] of [
    [ihex(record(0, 0x1000, [1]), record(0, 0x1002, [3]), eof), "hex"],
    [elfFixture(false, [{ address: 0x1000, data: [1] }, { address: 0x1002, data: [3] }]), "elf"],
    [uf2Fixture([{ address: 0x1000, data: [1, 2, 3, 4] }, { address: 0x1008, data: [5, 6, 7, 8] }]), "uf2"]
  ]) assert.throws(() => parseFirmwareImage(input, { format }), /gaps/);
});

test("HEX explicit gap filling keeps exact range and size validation", () => {
  const input = ihex(record(0, 0x1003, [3]), record(0, 0x1000, [1]), eof);
  assert.throws(() => readHex(input), /gaps/);
  assert.throws(() => readHex(input, { end: 0x1004 }), /together/);
  assert.throws(() => readHex(input, { fill: 255 }), /together/);
  assert.throws(() => readHex(input, { base: 0xfff, end: 0x1004, fill: 0 }), /lowest/);
  assert.throws(() => readHex(input, { end: 0x1003, fill: 0 }), /outside/);
  assert.deepEqual(readHex(input, { end: 0x1006, fill: 255 }), new Uint8Array([1, 255, 255, 3, 255, 255]));
  assert.throws(() => readHex(input, { end: 0x1000 + MAX_BYTES + 1, fill: 0 }), /16 MiB/);
  assert.throws(() => readHex(input, { end: 0x1003, fill: 256 }), /one byte/);
  const options = { format: "hex", fillGaps: true, fill: 255 };
  const filled = parseFirmwareSegments(input, options);
  assert.equal(filled.filledGaps, true);
  assert.deepEqual(filled.regions, [{ address: 0x1000, bytes: new Uint8Array([1, 255, 255, 3]) }]);
  assert.throws(() => parseFirmwareSegments(elfFixture(), { format: "elf", fillGaps: true, fill: 0 }), /Gap filling/);
});

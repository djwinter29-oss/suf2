// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import test from "node:test";
import assert from "node:assert/strict";
import { parseIntelHex } from "../../../web/core/input/intel-hex.js";
import { parseFirmwareImage, parseFirmwareSegments } from "../../../web/core/input/loader.js";
import { encoder, record, eof, ihex } from "../../fixtures.js";
import { readHex } from "./fixtures.js";

test("Intel HEX retains addresses, handles 64 KiB boundaries and validates records", () => {
  assert.deepEqual(readHex(ihex(record(0, 0x1000, [1, 2]), record(0, 0x1002, [3]), eof)), new Uint8Array([1, 2, 3]));
  const segment = ihex(record(2, 0, [0x01, 0x00]), record(0, 2, [7]), record(3, 0, [0, 0, 0x10, 2]), eof);
  assert.deepEqual(readHex(segment, { base: 0x1002 }), new Uint8Array([7]));
  const linear = [record(4, 0, [0x08, 0]), record(0, 0x1000, [8]), record(5, 0, [0x08, 0, 0x10, 0]), eof].join("\r\n");
  assert.deepEqual(readHex(encoder.encode(linear), { base: 0x08001000 }), new Uint8Array([8]));
  assert.deepEqual(parseIntelHex(ihex(
    record(3, 0, [0, 0, 0, 0]), record(5, 0, [0, 0, 0, 0]), eof
  )), []);
  assert.deepEqual(readHex(ihex(record(4, 0, [255, 255]), record(0, 65535, [42]), eof), { base: 0xffffffff }), new Uint8Array([42]));

  const crossing = ihex(record(4, 0, [0x08, 0]), record(0, 0xfffe, [1, 2, 3, 4]), eof);
  assert.deepEqual(parseFirmwareImage(crossing, { format: "hex" }),
    { base: 0x0800fffe, image: new Uint8Array([1, 2, 3, 4]) });
  const wrapped = ihex(record(2, 0, [0x01, 0]), record(0, 0xffff, [1, 2]), eof);
  assert.deepEqual(parseIntelHex(wrapped), [
    { address: 0x10fff, bytes: new Uint8Array([1]) },
    { address: 0x1000, bytes: new Uint8Array([2]) }
  ]);
  const mixed = parseIntelHex(ihex(
    record(2, 0, [0x01, 0]), record(0, 0xffff, [1, 2]),
    record(4, 0, [0x08, 0]), record(0, 0xffff, [3, 4]), record(0, 0, [5]),
    record(2, 0, [0x02, 0]), record(0, 0xffff, [6, 7]), eof
  ));
  assert.deepEqual(mixed.map(segment => segment.address),
    [0x10fff, 0x1000, 0x0800ffff, 0x08000000, 0x11fff, 0x2000]);
  assert.deepEqual(mixed.flatMap(segment => [...segment.bytes]), [1, 2, 3, 4, 5, 6, 7]);
  const filled = parseFirmwareSegments(wrapped, { format: "hex", fillGaps: true, fill: 0xee });
  assert.equal(filled.regions.length, 1);
  assert.equal(filled.regions[0].bytes.length, 65536);
  assert.equal(filled.regions[0].bytes[0], 2);
  assert.equal(filled.regions[0].bytes[65535], 1);
  assert.equal(filled.regions[0].bytes[1], 0xee);

  const data = record(0, 0x1000, [1, 2]);
  const invalid = [
    [encoder.encode(`${data.slice(0, -2)}00\n${eof}`), /checksum/],
    [encoder.encode(":0100000001FE0\n" + eof), /malformed/],
    [encoder.encode(":0200000001FD\n" + eof), /length/],
    [ihex(data), /EOF/],
    [ihex(eof, data), /after EOF/],
    [ihex(record(1, 1)), /EOF must/],
    [ihex(record(1, 0, [0])), /EOF must/],
    [ihex(data, eof, eof), /after EOF/],
    [ihex(record(6), eof), /unsupported record type/],
    [ihex(record(2, 1, [0, 0]), eof), /extended address/],
    [ihex(record(4, 0, [0]), eof), /extended address/],
    [ihex(record(3, 0, [0]), eof), /start address/],
    [ihex(record(5, 1, [0, 0, 0, 0]), eof), /start address/],
    [ihex(record(3, 0, [0, 0, 0, 0]), record(3, 0, [0, 0, 0, 0]), eof), /duplicate start/],
    [ihex(record(5, 0, [0, 0, 0, 0]), record(5, 0, [0, 0, 0, 0]), eof), /duplicate start/],
    [ihex(record(4, 0, [255, 255]), record(0, 65535, [1, 2]), eof), /overflow/],
    [ihex(data, record(0, 0x1001, [2]), eof), /overlapping/],
    [ihex(data, data, eof), /overlapping/],
    [encoder.encode(`:${"00".repeat(261)}\n${eof}`), /malformed/],
    [encoder.encode("é"), /ASCII/]
  ];
  for (const [input, pattern] of invalid) assert.throws(() => readHex(input), pattern);
});

test("Intel HEX coalesces adjacent records and bounds separate data ranges", () => {
  const count = 16_385;
  const contiguous = encoder.encode([
    ...Array.from({ length: count }, (_, address) => record(0, address, [address & 255])),
    eof
  ].join("\n"));
  const merged = parseIntelHex(contiguous);
  assert.equal(merged.length, 1);
  assert.equal(merged[0].bytes.length, count);

  const fragmented = encoder.encode([
    ...Array.from({ length: count }, (_, index) => record(0, index * 2, [index & 255])),
    eof
  ].join("\n"));
  assert.throws(() => parseIntelHex(fragmented), /16384 separate data ranges/);
});

test("Intel HEX retains maximum-length records independently of later records", () => {
  const payload = Array.from({ length: 255 }, (_, index) => index);
  const input = encoder.encode([
    record(0, 0x1000, payload).toLowerCase(),
    record(0, 0x2000, [0xff]), eof
  ].join("\r\n"));
  assert.deepEqual(parseIntelHex(input), [
    { address: 0x1000, bytes: new Uint8Array(payload) },
    { address: 0x2000, bytes: new Uint8Array([0xff]) }
  ]);
  for (const invalid of ["G", "/", ":"]) {
    const line = record(0, 0x1000, [1]);
    assert.throws(() => parseIntelHex(encoder.encode(
      `${line.slice(0, 9)}${invalid}${line.slice(10)}\n${eof}`
    )), /line 1: malformed/);
  }
});

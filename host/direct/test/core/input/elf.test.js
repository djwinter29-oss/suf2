// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import test from "node:test";
import assert from "node:assert/strict";
import { parseElf } from "../../../web/core/input/elf.js";
import { parseFirmware } from "../../../web/core/input/loader.js";
import { elfFixture } from "./fixtures.js";

for (const elf64 of [false, true]) {
  const name = elf64 ? "ELF64" : "ELF32";
  test(`${name} uses physical PT_LOAD bytes, excludes BSS and rejects malformed input`, () => {
    const input = elfFixture(elf64, [
      { address: 0x1000, data: [1, 2], memorySize: 99 },
      { address: 0x1002, data: [3] },
      { address: 0x1003, data: [], memorySize: 4096 },
      { address: 0x5000, data: [9], type: 4 }
    ]);
    assert.deepEqual(parseFirmware(input, { format: "elf", base: 0x1000 }), new Uint8Array([1, 2, 3]));
    assert.equal(parseElf(input).length, 2);
    const unused = elfFixture(elf64, [
      { address: 0x1000, data: [1, 2, 3] },
      { address: 0x2000, data: [9], type: 0 }
    ]);
    const unusedView = new DataView(unused.buffer, unused.byteOffset, unused.byteLength);
    if (elf64) unusedView.setBigUint64(64 + 56 + 8, 0xffffffffffffffffn, true);
    else unusedView.setUint32(52 + 32 + 4, 0xffffffff, true);
    assert.deepEqual(parseFirmware(unused, { format: "elf", base: 0x1000 }), new Uint8Array([1, 2, 3]));
    assert.throws(() => parseFirmware(input, { format: "elf", base: 0x9000 }), /lowest/);
    assert.throws(() => parseFirmware(input, { format: "elf", base: 0x1000, end: 0x1002, fill: 0 }), /outside/);
    const sparse = elfFixture(elf64, [{ address: 0x1000, data: [1] }, { address: 0x1003, data: [4] }]);
    assert.throws(() => parseFirmware(sparse, { format: "elf", base: 0x1000 }), /gaps/);
    assert.deepEqual(parseFirmware(sparse, { format: "elf", base: 0x1000, end: 0x1005, fill: 0 }),
      new Uint8Array([1, 0, 0, 4, 0]));
    const malformed = input.slice();
    malformed[0] = 0;
    assert.throws(() => parseElf(malformed), /magic/);
    assert.throws(() => parseElf(input.subarray(0, 15)), /magic/);
    const headerSize = elf64 ? 64 : 52;
    assert.throws(() => parseElf(input.subarray(0, headerSize - 1)), /header is truncated/);
    const mutations = [
      [view => view.setUint8(4, 3), /ELF32/],
      [view => view.setUint8(5, 2), /little-endian/],
      [view => view.setUint8(6, 2), /identification version/],
      [view => view.setUint16(16, 3, true), /ET_EXEC/],
      [view => view.setUint32(20, 2, true), /ELF version/],
      [view => view.setUint16(elf64 ? 52 : 40, 1, true), /header size/],
      [view => view.setUint16(elf64 ? 54 : 42, 1, true), /program header size/],
      [view => view.setUint16(elf64 ? 56 : 44, 0xffff, true), /ordinary/],
      [view => view.setUint16(elf64 ? 56 : 44, 500, true), /table is out of bounds/],
      [view => view.setUint32(elf64 ? 32 : 28, 0, true), /table is out of bounds/],
      [view => view.setUint32(headerSize + (elf64 ? 8 : 4), 0xffff, true), /file bytes/],
      [view => view.setUint32(headerSize + (elf64 ? 40 : 20), 1, true), /filesz exceeds memsz/],
      [view => view.setUint32(headerSize + (elf64 ? 24 : 12), 0xffffffff, true), /physical address/]
    ];
    for (const [mutate, pattern] of mutations) {
      const candidate = elfFixture(elf64);
      mutate(new DataView(candidate.buffer));
      assert.throws(() => parseElf(candidate), pattern);
    }
    if (elf64) {
      const wideAddress = elfFixture(true);
      new DataView(wideAddress.buffer).setBigUint64(headerSize + 24, 0x100000000n, true);
      assert.throws(() => parseElf(wideAddress), /physical address/);
      const wideOffset = elfFixture(true);
      new DataView(wideOffset.buffer).setBigUint64(32, 1n << 63n, true);
      assert.throws(() => parseElf(wideOffset), /table is out of bounds/);
    }
    const overlap = elfFixture(elf64, [{ address: 0x1000, data: [1, 2] }, { address: 0x1001, data: [2] }]);
    assert.throws(() => parseFirmware(overlap, { format: "elf", base: 0x1000 }), /overlapping/);
    assert.throws(() => parseFirmware(elfFixture(elf64, [{ address: 0x1000, data: [] }]), { format: "elf" }), /no file-backed/);
  });
}

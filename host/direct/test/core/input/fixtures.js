// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import { parseFirmware } from "../../../web/core/input/loader.js";

export const readHex = (input, options = {}) =>
  parseFirmware(input, { format: "hex", base: 0x1000, ...options });

export function elfFixture(elf64 = false, segments = [
  { address: 0x1000, data: [0x11, 0x22], memorySize: 6 },
  { address: 0x1002, data: [0x33] }
]) {
  const headerSize = elf64 ? 64 : 52;
  const phSize = elf64 ? 56 : 32;
  const tableEnd = headerSize + segments.length * phSize;
  const bytes = new Uint8Array(tableEnd + segments.reduce((sum, segment) => sum + (segment.data?.length ?? 0), 0));
  bytes.set([0x7f, 0x45, 0x4c, 0x46, elf64 ? 2 : 1, 1, 1]);
  const view = new DataView(bytes.buffer);
  const u16 = (offset, value) => view.setUint16(offset, value, true);
  const u32 = (offset, value) => view.setUint32(offset, value, true);
  const wide = (offset, value) => elf64 ? view.setBigUint64(offset, BigInt(value), true) : u32(offset, value);
  u16(16, 2);
  u16(18, 40);
  u32(20, 1);
  wide(24, 0x1001);
  wide(elf64 ? 32 : 28, headerSize);
  u16(elf64 ? 52 : 40, headerSize);
  u16(elf64 ? 54 : 42, phSize);
  u16(elf64 ? 56 : 44, segments.length);
  let cursor = tableEnd;
  for (let index = 0; index < segments.length; index++) {
    const segment = segments[index];
    const data = segment.data ?? [];
    const offset = headerSize + index * phSize;
    u32(offset, segment.type ?? 1);
    wide(offset + (elf64 ? 8 : 4), cursor);
    wide(offset + (elf64 ? 16 : 8), 0x9000 + index * 16);
    wide(offset + (elf64 ? 24 : 12), segment.address);
    wide(offset + (elf64 ? 32 : 16), data.length);
    wide(offset + (elf64 ? 40 : 20), segment.memorySize ?? data.length);
    bytes.set(data, cursor);
    cursor += data.length;
  }
  return bytes;
}

export function uf2Fixture(segments = [
  { address: 0x1004, data: [5, 6, 7, 8] },
  { address: 0x1000, data: [1, 2, 3, 4] }
], flags = 0x2000, familyOrSize = 0xe48bff56) {
  const bytes = new Uint8Array(segments.length * 512);
  const view = new DataView(bytes.buffer);
  for (let index = 0; index < segments.length; index++) {
    const offset = index * 512;
    const segment = segments[index];
    view.setUint32(offset, 0x0a324655, true);
    view.setUint32(offset + 4, 0x9e5d5157, true);
    view.setUint32(offset + 8, flags, true);
    view.setUint32(offset + 12, segment.address, true);
    view.setUint32(offset + 16, segment.data.length, true);
    view.setUint32(offset + 20, index, true);
    view.setUint32(offset + 24, segments.length, true);
    view.setUint32(offset + 28, familyOrSize, true);
    bytes.set(segment.data, offset + 32);
    view.setUint32(offset + 508, 0x0ab16f30, true);
  }
  return bytes;
}

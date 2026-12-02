// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import { ADDRESS_LIMIT, bytesOf, fail } from "./shared.js";

export function parseElf(input) {
  const bytes = bytesOf(input);
  if (bytes.length < 16 || bytes[0] !== 0x7f || bytes[1] !== 0x45 || bytes[2] !== 0x4c || bytes[3] !== 0x46) {
    fail("ELF magic is invalid.");
  }
  const elf64 = bytes[4] === 2;
  if (bytes[4] !== 1 && !elf64) fail("Only ELF32 and ELF64 are supported.");
  if (bytes[5] !== 1) fail("Only little-endian ELF is supported.");
  if (bytes[6] !== 1) fail("Unsupported ELF identification version.");
  const size = elf64 ? 64 : 52;
  if (bytes.length < size) fail("ELF header is truncated.");
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const u16 = offset => view.getUint16(offset, true);
  const u32 = offset => view.getUint32(offset, true);
  const wide = offset => elf64 ? view.getBigUint64(offset, true) : BigInt(u32(offset));
  if (u16(16) !== 2) fail("ELF must be ET_EXEC, not relocatable or a shared object.");
  if (u32(20) !== 1) fail("Unsupported ELF version.");
  if (u16(elf64 ? 52 : 40) !== size) fail("ELF header size is invalid.");
  const phOffset = wide(elf64 ? 32 : 28);
  const phSize = u16(elf64 ? 54 : 42);
  const phCount = u16(elf64 ? 56 : 44);
  if (!phCount || phCount === 0xffff) fail("ELF needs an ordinary, nonempty program header table.");
  if (phSize !== (elf64 ? 56 : 32)) fail("ELF program header size is invalid.");
  if (phOffset < BigInt(size) || phOffset + BigInt(phSize * phCount) > BigInt(bytes.length)) {
    fail("ELF program header table is out of bounds.");
  }
  const segments = [];
  for (let index = 0; index < phCount; index++) {
    const offset = Number(phOffset) + index * phSize;
    if (u32(offset) !== 1) continue;
    const fileOffset = wide(offset + (elf64 ? 8 : 4));
    const address = wide(offset + (elf64 ? 24 : 12));
    const fileSize = wide(offset + (elf64 ? 32 : 16));
    const memorySize = wide(offset + (elf64 ? 40 : 20));
    if (fileSize > memorySize) fail(`ELF PT_LOAD ${index}: filesz exceeds memsz.`);
    if (!fileSize) continue; // BSS is not firmware file content.
    if (fileOffset + fileSize > BigInt(bytes.length)) fail(`ELF PT_LOAD ${index}: file bytes are out of bounds.`);
    if (address >= BigInt(ADDRESS_LIMIT) || address + fileSize > BigInt(ADDRESS_LIMIT)) {
      fail(`ELF PT_LOAD ${index}: physical address is outside the 32-bit range.`);
    }
    segments.push({
      address: Number(address),
      bytes: bytes.subarray(Number(fileOffset), Number(fileOffset + fileSize))
    });
  }
  return segments;
}

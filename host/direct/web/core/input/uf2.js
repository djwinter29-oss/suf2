// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import {
  BLOCK_SIZE,
  END_MAGIC_OFFSET,
  FLAG_FAMILY_ID,
  MAGIC_END,
  MAGIC_START_0,
  MAGIC_START_1,
  MAX_PAYLOAD,
  PAYLOAD_OFFSET,
  SUF2_FAMILY
} from "../format/uf2.js";

const MAX_BYTES = 16 * 1024 * 1024;
const ADDRESS_LIMIT = 0x100000000;

function fail(message) {
  throw new Error(message);
}

function bytesOf(input) {
  const bytes = input instanceof ArrayBuffer ? new Uint8Array(input) : input;
  if (!(bytes instanceof Uint8Array)) fail("Input must be bytes.");
  if (!bytes.length || bytes.length > MAX_BYTES) fail("Input must be 1 byte to 16 MiB.");
  return bytes;
}

function readBlock(data, index) {
  const offset = index * BLOCK_SIZE;
  const view = new DataView(data.buffer, data.byteOffset + offset, BLOCK_SIZE);
  const u32 = field => view.getUint32(field, true);
  const label = `UF2 block ${index}`;
  if (u32(0) !== MAGIC_START_0 || u32(4) !== MAGIC_START_1 || u32(END_MAGIC_OFFSET) !== MAGIC_END) {
    fail(`${label}: invalid magic.`);
  }
  const flags = u32(8);
  const metadata = u32(28);
  if ((flags & FLAG_FAMILY_ID) && metadata === SUF2_FAMILY) {
    fail("SUF2 packages are not firmware input; select the original BIN, HEX, ELF or ordinary UF2.");
  }
  if (flags !== 0 && flags !== FLAG_FAMILY_ID) {
    fail(`${label}: unsupported flags; only ordinary main-flash UF2 without metadata extensions is supported.`);
  }
  const address = u32(12);
  const size = u32(16);
  if (!size || size > MAX_PAYLOAD || size % 4 || address % 4 || address + size > ADDRESS_LIMIT) {
    fail(`${label}: payload must be 4 to 476 bytes, with 4-byte-aligned length/address and no address overflow.`);
  }
  if (data.subarray(offset + PAYLOAD_OFFSET + size, offset + END_MAGIC_OFFSET).some(byte => byte !== 0)) {
    fail(`${label}: nonzero content padding.`);
  }
  return {
    address,
    bytes: data.subarray(offset + PAYLOAD_OFFSET, offset + PAYLOAD_OFFSET + size),
    number: u32(20),
    total: u32(24),
    kind: [flags, metadata]
  };
}

export function parseUf2(input) {
  const bytes = bytesOf(input);
  if (bytes.length % BLOCK_SIZE) fail("UF2 input must contain complete 512-byte blocks.");
  const count = bytes.length / BLOCK_SIZE;
  const seen = new Uint8Array(count);
  const segments = [];
  let firstKind;
  for (let index = 0; index < count; index++) {
    const block = readBlock(bytes, index);
    if (index === 0) firstKind = block.kind;
    else if (block.kind[0] !== firstKind[0] || block.kind[1] !== firstKind[1]) {
      fail(`UF2 block ${index}: inconsistent flags or family/file-size metadata.`);
    }
    if (block.total !== count || block.number >= count) {
      fail(`UF2 block ${index}: inconsistent block count or out-of-range block number.`);
    }
    if (seen[block.number]) fail(`UF2 block ${index}: duplicate block number.`);
    seen[block.number] = 1;
    segments.push({ address: block.address, bytes: block.bytes });
  }
  return segments;
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import { ADDRESS_LIMIT, MAX_BYTES, fail } from "./shared.js";
import { checkBase } from "./address.js";

export function normalizeSegments(segments, { base, end, fill } = {}) {
  checkBase(base);
  const explicit = end !== undefined;
  if (explicit !== (fill !== undefined)) fail("Exclusive end and fill byte must be supplied together.");
  if (explicit && (!Number.isInteger(end) || end <= base || end > ADDRESS_LIMIT)) {
    fail("Exclusive end must be above base and at most 0x100000000.");
  }
  if (explicit && (!Number.isInteger(fill) || fill < 0 || fill > 255)) fail("Fill must be one byte.");
  const sorted = [...segments].sort((a, b) => a.address - b.address);
  if (!sorted.length) fail("Firmware contains no file-backed image bytes.");
  let cursor = base;
  for (const segment of sorted) {
    if (!(segment.bytes instanceof Uint8Array) || !segment.bytes.length ||
        !Number.isInteger(segment.address) || segment.address < 0 ||
        segment.address + segment.bytes.length > ADDRESS_LIMIT) fail("Invalid image segment.");
  }
  if (sorted[0].address !== base) fail("Base must equal the lowest included firmware address.");
  for (const segment of sorted) {
    if (segment.address < cursor) fail("Firmware contains overlapping address ranges.");
    if (segment.address > cursor && !explicit) fail("Firmware contains sparse address gaps. Provide a contiguous image or an explicit range and fill byte.");
    cursor = segment.address + segment.bytes.length;
    if (explicit && cursor > end) fail("Firmware bytes lie outside the explicit range; no bytes may be dropped.");
  }
  const length = (explicit ? end : cursor) - base;
  if (length <= 0 || length > MAX_BYTES) fail("Normalized image must be 1 byte to 16 MiB.");
  const image = new Uint8Array(length);
  if (explicit) image.fill(fill);
  for (const segment of sorted) image.set(segment.bytes, segment.address - base);
  return image;
}

export function mergeRegions(input, {
  invalidMessage = "Invalid image segment.",
  overlapMessage = "Firmware contains overlapping address ranges.",
  maxRegions,
  maxRegionsMessage
} = {}) {
  const sorted = [...input].sort((a, b) => a.address - b.address);
  const groups = [];
  let includedBytes = 0;
  for (const region of sorted) {
    if (!region || !(region.bytes instanceof Uint8Array) || !region.bytes.length ||
        !Number.isInteger(region.address) || region.address < 0 ||
        region.address + region.bytes.length > ADDRESS_LIMIT) {
      throw new Error(invalidMessage);
    }
    includedBytes += region.bytes.length;
    if (includedBytes > MAX_BYTES) throw new Error("Included firmware bytes must not exceed 16 MiB.");
    const previous = groups.at(-1);
    if (previous) {
      const end = previous.address + previous.length;
      if (region.address < end) throw new Error(overlapMessage);
      if (region.address === end) {
        previous.parts.push(region.bytes);
        previous.length += region.bytes.length;
        continue;
      }
    }
    groups.push({ address: region.address, length: region.bytes.length, parts: [region.bytes] });
    if (maxRegions !== undefined && groups.length > maxRegions) throw new Error(maxRegionsMessage);
  }
  return {
    regions: groups.map(group => {
      const bytes = new Uint8Array(group.length);
      let offset = 0;
      for (const part of group.parts) {
        bytes.set(part, offset);
        offset += part.length;
      }
      return { address: group.address, bytes };
    }),
    includedBytes
  };
}

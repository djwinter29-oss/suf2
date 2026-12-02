// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import { ADDRESS_LIMIT, bytesOf, fail, MAX_BYTES } from "./shared.js";
import { parseBin } from "./bin.js";
import { parseElf } from "./elf.js";
import { parseIntelHex } from "./intel-hex.js";
import { mergeRegions, normalizeSegments } from "./regions.js";
import { parseUf2 } from "./uf2.js";

function readFirmwareSegments(input, { format, base } = {}) {
  const bytes = bytesOf(input);
  let segments;
  if (format === "bin") {
    segments = parseBin(bytes, base);
  } else if (format === "hex") segments = parseIntelHex(bytes);
  else if (format === "elf") segments = parseElf(bytes);
  else if (format === "uf2") segments = parseUf2(bytes);
  else fail("Select BIN, Intel HEX, ELF or ordinary UF2.");
  if (!segments.length) fail("Firmware contains no file-backed image bytes.");
  return segments;
}

export function parseFirmwareImage(input, { format, base, end, fill, fillGaps = false } = {}) {
  const segments = readFirmwareSegments(input, { format, base });
  if (typeof fillGaps !== "boolean") fail("Fill-gaps selection must be a boolean.");
  if (fillGaps) {
    if (format !== "hex" || end !== undefined || fill === undefined) {
      fail("Automatic gap filling requires Intel HEX, a fill byte and no explicit end.");
    }
    end = segments.reduce((highest, segment) => Math.max(highest, segment.address + segment.bytes.length), 0);
  }
  if (base === undefined) base = segments.reduce((lowest, segment) => Math.min(lowest, segment.address), ADDRESS_LIMIT);
  return { image: normalizeSegments(segments, { base, end, fill }), base };
}

export function parseFirmwareSegments(input, { format, base, fillGaps = false, fill } = {}) {
  const segments = readFirmwareSegments(input, { format, base });
  if (typeof fillGaps !== "boolean") fail("Fill-gaps selection must be a boolean.");
  if (fillGaps && (format !== "hex" || !Number.isInteger(fill) || fill < 0 || fill > 255)) {
    fail("Gap filling requires Intel HEX and a one-byte fill value.");
  }
  const normalized = mergeRegions(segments);
  const regions = normalized.regions;
  const first = regions[0].address;
  const last = regions.at(-1);
  const end = last.address + last.bytes.length;
  if (format === "bin" && base !== first) fail("Base must equal the lowest included firmware address.");
  if (fillGaps && regions.length > 1) {
    const length = end - first;
    if (length > MAX_BYTES) fail("Gap-filled image must not exceed 16 MiB.");
    const image = new Uint8Array(length).fill(fill);
    for (const region of regions) {
      image.set(region.bytes, region.address - first);
    }
    return { regions: [{ address: first, bytes: image }], base: first, totalBytes: length, filledGaps: true };
  }
  return {
    regions, base: first, totalBytes: normalized.includedBytes, filledGaps: false
  };
}

export function parseFirmware(input, options = {}) {
  return parseFirmwareImage(input, options).image;
}

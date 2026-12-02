// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import { ADDRESS_LIMIT, bytesOf, fail, MAX_HEX_SEGMENTS } from "./shared.js";

function hexDigit(code) {
  if (code >= 48 && code <= 57) return code - 48;
  if (code >= 65 && code <= 70) return code - 55;
  if (code >= 97 && code <= 102) return code - 87;
  return -1;
}

export function parseIntelHex(input) {
  const bytes = bytesOf(input);
  if (bytes.some(byte => byte > 127)) fail("Intel HEX must contain ASCII text.");
  const text = new TextDecoder().decode(bytes);
  const record = new Uint8Array(260);
  const segments = [];
  let upper = 0;
  let segmented = false;
  let eof = false;
  const startTypes = new Set();
  let lineStart = 0;
  let lineNumber = 0;

  const appendSegment = (address, data) => {
    if (!data.length) return;
    const previous = segments.at(-1);
    if (previous && address === previous.address + previous.length) {
      const length = previous.length + data.length;
      if (length > previous.bytes.length) {
        const expanded = new Uint8Array(Math.max(length, previous.bytes.length * 2));
        expanded.set(previous.bytes.subarray(0, previous.length));
        previous.bytes = expanded;
      }
      previous.bytes.set(data, previous.length);
      previous.length = length;
      return;
    }
    if (segments.length >= MAX_HEX_SEGMENTS) {
      fail(`Intel HEX exceeds the dashboard limit of ${MAX_HEX_SEGMENTS} separate data ranges.`);
    }
    segments.push({ address, bytes: data.slice(), length: data.length });
  };

  while (lineStart < text.length) {
    lineNumber++;
    const newline = text.indexOf("\n", lineStart);
    const lineEnd = newline === -1 ? text.length : newline;
    let line = text.slice(lineStart, lineEnd);
    if (line.endsWith("\r")) line = line.slice(0, -1);
    const label = `Intel HEX line ${lineNumber}`;
    if (line !== "") {
      if (eof) fail(`${label}: record after EOF.`);
      if (line.length < 11 || line.length > 521 || line[0] !== ":" || (line.length - 1) % 2) {
        fail(`${label}: malformed record.`);
      }
      const recordLength = (line.length - 1) / 2;
      let checksum = 0;
      for (let index = 0; index < recordLength; index++) {
        const high = hexDigit(line.charCodeAt(1 + index * 2));
        const low = hexDigit(line.charCodeAt(2 + index * 2));
        if (high < 0 || low < 0) fail(`${label}: malformed record.`);
        record[index] = high * 16 + low;
        checksum += record[index];
      }
      const count = record[0];
      if (recordLength !== count + 5) fail(`${label}: incorrect record length.`);
      if (checksum % 256 !== 0) fail(`${label}: checksum mismatch.`);
      const address = record[1] * 256 + record[2];
      const type = record[3];
      const data = record.subarray(4, 4 + count);
      if (type === 0) {
        const absolute = upper + address;
        const leading = segmented ? Math.min(count, 0x10000 - address) : count;
        if (absolute + leading > ADDRESS_LIMIT) fail(`${label}: address overflow.`);
        if (leading) appendSegment(absolute, data.subarray(0, leading));
        if (leading < count) appendSegment(upper, data.subarray(leading));
      } else if (type === 1) {
        if (count !== 0 || address !== 0) fail(`${label}: EOF must have length and address zero.`);
        eof = true;
      } else if (type === 2 || type === 4) {
        if (count !== 2 || address !== 0) fail(`${label}: extended address must have length 2 and address zero.`);
        upper = (data[0] * 256 + data[1]) * (type === 2 ? 16 : 65536);
        segmented = type === 2;
      } else if (type === 3 || type === 5) {
        if (count !== 4 || address !== 0) fail(`${label}: start address must have length 4 and address zero.`);
        if (startTypes.has(type)) fail(`${label}: duplicate start address type ${type}.`);
        startTypes.add(type);
        // Start records describe an entry point, not the execution base.
      } else {
        fail(`${label}: unsupported record type ${type}.`);
      }
    }
    if (newline === -1) break;
    lineStart = newline + 1;
  }
  if (!eof) fail("Intel HEX is missing its EOF record.");
  return segments.map(({ address, bytes, length }) => ({ address, bytes: bytes.subarray(0, length) }));
}

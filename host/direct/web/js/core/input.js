export const MAX_BYTES = 16 * 1024 * 1024;
const ADDRESS_LIMIT = 0x100000000;
const MAX_HEX_SEGMENTS = 16_384;

function fail(message) {
  throw new Error(message);
}

function bytesOf(input) {
  const bytes = input instanceof ArrayBuffer ? new Uint8Array(input) : input;
  if (!(bytes instanceof Uint8Array)) fail("Input must be bytes.");
  if (!bytes.length || bytes.length > MAX_BYTES) fail("Input must be 1 byte to 16 MiB.");
  return bytes;
}

export function parseAddress(text, name = "Address", exclusive = false) {
  if (typeof text !== "string" || !/^(?:0x[0-9a-f]+|[0-9]+)$/i.test(text.trim())) {
    fail(`${name} must be a decimal integer or hexadecimal integer prefixed with 0x.`);
  }
  const value = Number(text.trim());
  if (!Number.isSafeInteger(value) || value < 0 || value > (exclusive ? ADDRESS_LIMIT : ADDRESS_LIMIT - 1)) {
    fail(`${name} is outside the 32-bit address range.`);
  }
  return value;
}

export function parseFill(text) {
  if (typeof text !== "string" || !/^(?:0x)?[0-9a-f]{2}$/i.test(text.trim())) {
    fail("Fill byte must be exactly two hexadecimal digits, optionally prefixed with 0x.");
  }
  return Number.parseInt(text.trim().replace(/^0x/i, ""), 16);
}

function checkBase(base) {
  if (!Number.isInteger(base) || base < 0 || base >= ADDRESS_LIMIT) fail("Base must be a 32-bit unsigned address.");
}

export function parseIntelHex(input) {
  const bytes = bytesOf(input);
  if (bytes.some(byte => byte > 127)) fail("Intel HEX must contain ASCII text.");
  const text = new TextDecoder().decode(bytes);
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
      if (line.length < 11 || line.length > 521 || !/^:[0-9a-f]+$/i.test(line) || (line.length - 1) % 2) {
        fail(`${label}: malformed record.`);
      }
      const record = Uint8Array.from(line.slice(1).match(/../g), pair => Number.parseInt(pair, 16));
      const count = record[0];
      if (record.length !== count + 5) fail(`${label}: incorrect record length.`);
      if (record.reduce((sum, byte) => sum + byte, 0) % 256 !== 0) fail(`${label}: checksum mismatch.`);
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

export function parseUf2(input) {
  const bytes = bytesOf(input);
  if (bytes.length % 512) fail("UF2 input must contain complete 512-byte blocks.");
  const count = bytes.length / 512;
  const seen = new Uint8Array(count);
  const segments = [];
  let flags;
  let familyOrSize;
  for (let index = 0; index < count; index++) {
    const offset = index * 512;
    const view = new DataView(bytes.buffer, bytes.byteOffset + offset, 512);
    const u32 = field => view.getUint32(field, true);
    const label = `UF2 block ${index}`;
    if (u32(0) !== 0x0a324655 || u32(4) !== 0x9e5d5157 || u32(508) !== 0x0ab16f30) {
      fail(`${label}: invalid magic.`);
    }
    const blockFlags = u32(8);
    const metadata = u32(28);
    if ((blockFlags & 0x2000) && metadata === 0x1e0424ed) {
      fail("SUF2 packages are not firmware input; select the original BIN, HEX, ELF or ordinary UF2.");
    }
    if (blockFlags !== 0 && blockFlags !== 0x2000) {
      fail(`${label}: unsupported flags; only ordinary main-flash UF2 without metadata extensions is supported.`);
    }
    if (index === 0) {
      flags = blockFlags;
      familyOrSize = metadata;
    } else if (blockFlags !== flags || metadata !== familyOrSize) {
      fail(`${label}: inconsistent flags or family/file-size metadata.`);
    }
    const number = u32(20);
    if (u32(24) !== count || number >= count) fail(`${label}: inconsistent block count or out-of-range block number.`);
    if (seen[number]) fail(`${label}: duplicate block number.`);
    seen[number] = 1;
    const address = u32(12);
    const size = u32(16);
    if (!size || size > 476 || size % 4 || address % 4 || address + size > ADDRESS_LIMIT) {
      fail(`${label}: payload must be 4 to 476 bytes, with 4-byte-aligned length/address and no address overflow.`);
    }
    if (bytes.subarray(offset + 32 + size, offset + 508).some(byte => byte !== 0)) {
      fail(`${label}: nonzero content padding.`);
    }
    segments.push({ address, bytes: bytes.subarray(offset + 32, offset + 32 + size) });
  }
  return segments;
}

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

export function parseFirmwareImage(input, { format, base, end, fill, fillGaps = false } = {}) {
  const bytes = bytesOf(input);
  let segments;
  if (format === "bin") {
    checkBase(base);
    segments = [{ address: base, bytes }];
  } else if (format === "hex") segments = parseIntelHex(bytes);
  else if (format === "elf") segments = parseElf(bytes);
  else if (format === "uf2") segments = parseUf2(bytes);
  else fail("Select BIN, Intel HEX, ELF or ordinary UF2.");
  if (!segments.length) fail("Firmware contains no file-backed image bytes.");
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
  const bytes = bytesOf(input);
  let segments;
  if (format === "bin") {
    checkBase(base);
    segments = [{ address: base, bytes }];
  } else if (format === "hex") segments = parseIntelHex(bytes);
  else if (format === "elf") segments = parseElf(bytes);
  else if (format === "uf2") segments = parseUf2(bytes);
  else fail("Select BIN, Intel HEX, ELF or ordinary UF2.");
  if (!segments.length) fail("Firmware contains no file-backed image bytes.");
  if (typeof fillGaps !== "boolean") fail("Fill-gaps selection must be a boolean.");
  if (fillGaps && (format !== "hex" || !Number.isInteger(fill) || fill < 0 || fill > 255)) {
    fail("Gap filling requires Intel HEX and a one-byte fill value.");
  }
  const sorted = [...segments].sort((a, b) => a.address - b.address);
  const regions = [];
  let totalBytes = 0;
  for (const segment of sorted) {
    if (!(segment.bytes instanceof Uint8Array) || !segment.bytes.length ||
        !Number.isInteger(segment.address) || segment.address < 0 ||
        segment.address + segment.bytes.length > ADDRESS_LIMIT) fail("Invalid image segment.");
    totalBytes += segment.bytes.length;
    if (totalBytes > MAX_BYTES) fail("Included firmware bytes must not exceed 16 MiB.");
    const previous = regions.at(-1);
    const end = segment.address + segment.bytes.length;
    if (previous) {
      const previousEnd = previous.address + previous.length;
      if (segment.address < previousEnd) fail("Firmware contains overlapping address ranges.");
      if (segment.address === previousEnd) {
        previous.parts.push(segment.bytes);
        previous.length += segment.bytes.length;
        continue;
      }
    }
    regions.push({ address: segment.address, length: segment.bytes.length, parts: [segment.bytes] });
  }
  const first = regions[0].address;
  const last = regions.at(-1);
  const end = last.address + last.length;
  if (format === "bin" && base !== first) fail("Base must equal the lowest included firmware address.");
  if (fillGaps && regions.length > 1) {
    const length = end - first;
    if (length > MAX_BYTES) fail("Gap-filled image must not exceed 16 MiB.");
    const image = new Uint8Array(length).fill(fill);
    for (const region of regions) {
      let offset = region.address - first;
      for (const part of region.parts) {
        image.set(part, offset);
        offset += part.length;
      }
    }
    return { regions: [{ address: first, bytes: image }], base: first, totalBytes: length, filledGaps: true };
  }
  return {
    regions: regions.map(region => {
      const content = new Uint8Array(region.length);
      let offset = 0;
      for (const part of region.parts) {
        content.set(part, offset);
        offset += part.length;
      }
      return { address: region.address, bytes: content };
    }),
    base: first, totalBytes, filledGaps: false
  };
}

export function parseFirmware(input, options = {}) {
  return parseFirmwareImage(input, options).image;
}

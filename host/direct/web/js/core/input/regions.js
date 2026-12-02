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

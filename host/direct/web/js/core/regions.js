import { ADDRESS_LIMIT, MAX_BYTES } from "./limits.js";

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

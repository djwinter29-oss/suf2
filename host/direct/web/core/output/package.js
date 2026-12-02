// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import { MAX_REGIONS } from "../format/limits.js";
import { parseCreator, parseIdentifier, parseProductName } from "./metadata.js";
import { encodePackage, packageBlockCount } from "./encoder.js";
import { buildManifest, manifestSize } from "./manifest.js";
import { mergeRegions } from "../input/regions.js";
import { parseMasterKey } from "../keys/master-key.js";

const regionLimitMessage = `This dashboard supports at most ${MAX_REGIONS} regions per package.`;

// Regions must already be normalized into maximal, address-ordered ranges.
export function validatePackageLimits(regions) {
  if (regions.length > MAX_REGIONS) throw new Error(regionLimitMessage);
  packageBlockCount(regions, manifestSize(regions.length));
}

function normalizeRegions(input) {
  if (!Array.isArray(input) || !input.length) throw new Error("Firmware must contain at least one included region.");
  return mergeRegions(input, {
    invalidMessage: "Firmware region has an invalid address or byte range.",
    overlapMessage: "Firmware regions overlap.",
    maxRegions: MAX_REGIONS,
    maxRegionsMessage: regionLimitMessage
  });
}

export async function packSigned({
  regions, image, base, productName, signingKeyId, familyId, securityVersion = 0,
  timestamp = 0n, creator = "", privateKeyPem, encryptionMode = "none", masterKeyPem,
  masterKeyId = 0, onProgress
}, crypto = globalThis.crypto) {
  if (!crypto?.subtle) throw new Error("WebCrypto is unavailable. Use HTTPS or localhost in a supported browser.");
  if (onProgress !== undefined && typeof onProgress !== "function") {
    throw new Error("Progress callback must be a function.");
  }
  if (!["none", "firmware", "all"].includes(encryptionMode)) throw new Error("Choose none, firmware only or all blocks for encryption.");
  if (encryptionMode !== "none" && typeof crypto.getRandomValues !== "function") {
    throw new Error("A cryptographically secure random generator is required for encryption.");
  }
  if (encryptionMode !== "none") {
    parseIdentifier(String(masterKeyId), "Encryption master-key ID");
    const bundle = parseMasterKey(masterKeyPem);
    bundle.key.fill(0);
  }
  if (regions === undefined) {
    if (!(image instanceof Uint8Array) || !image.length || !Number.isInteger(base)) {
      throw new Error("Provide firmware regions or a nonempty image and base address.");
    }
    regions = [{ address: base, bytes: image }];
  }
  if (typeof privateKeyPem !== "string") throw new Error("A signing private key is required.");
  const product = parseProductName(productName);
  const keyId = parseIdentifier(String(signingKeyId), "Signing-key ID");
  if (!Number.isInteger(familyId) || familyId < 0 || familyId > 0xffffffff) throw new Error("Family ID must be a u32 value.");
  if (!Number.isInteger(securityVersion) || securityVersion < 0 || securityVersion > 0xffffffff) {
    throw new Error("Security version must be a u32 value.");
  }
  if (typeof timestamp === "number") {
    if (!Number.isSafeInteger(timestamp) || timestamp < 0) throw new Error("Timestamp must be a nonnegative safe integer.");
    timestamp = BigInt(timestamp);
  }
  if (typeof timestamp !== "bigint" || timestamp < 0n || timestamp > 0xffffffffffffffffn) {
    throw new Error("Timestamp must be an unsigned u64 value.");
  }
  const creatorBytes = parseCreator(creator);
  const normalized = normalizeRegions(regions);
  const imageRegions = normalized.regions;
  validatePackageLimits(imageRegions);
  const regionCount = imageRegions.length;
  const manifest = await buildManifest({
    regions: imageRegions, product, signingKeyId: keyId, timestamp, creator: creatorBytes,
    securityVersion, familyId, privateKeyPem
  }, crypto);
  privateKeyPem = null;

  const encoded = await encodePackage({
    manifest, regions: imageRegions, familyId, encryptionMode, masterKeyPem, masterKeyId, onProgress
  }, crypto);
  masterKeyPem = null;
  return {
    ...encoded, manifest, regions: imageRegions, includedBytes: normalized.includedBytes,
    regionCount, signingKeyId: keyId, familyId, encryptionMode
  };
}

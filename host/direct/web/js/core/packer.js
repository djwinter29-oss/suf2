import { MAX_BYTES } from "./input.js?v=6";
export { parseFirmware, parseFirmwareSegments } from "./input.js?v=6";

export const P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const MANIFEST_DOMAIN = new TextEncoder().encode("SUF2-REGION-MANIFEST\0");
const AEAD_DOMAIN = new TextEncoder().encode("SUF2-PACKAGE-BLOCK-AEAD\0");
const PACKAGE_INFO = new TextEncoder().encode("SUF2-PACKAGE-AEAD-v1");
const ADDRESS_LIMIT = 0x100000000;
const IMAGE_CHUNK = 256;
const CONTENT_LIMIT = 432;
const MAX_REGIONS = 1024;
const MAX_BLOCKS = 65536;

export function hex(bytes) {
  return Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
}

export function parseProductName(value) {
  if (typeof value !== "string" || value.length > 12 || !/^[\x20-\x7e]*$/.test(value)) {
    throw new Error("Product name must contain 0 to 12 printable ASCII characters.");
  }
  const encoded = new Uint8Array(12);
  encoded.set(new TextEncoder().encode(value));
  return encoded;
}

export function parseIdentifier(value, name = "Identifier", allowZero = false) {
  if (typeof value !== "string" || !/^(?:0x[0-9a-f]+|[0-9]+)$/i.test(value.trim())) {
    throw new Error(`${name} must be a decimal integer or 0x-prefixed hexadecimal integer.`);
  }
  const number = Number(value.trim());
  if (!Number.isSafeInteger(number) || number < (allowZero ? 0 : 1) || number > 0xffffffff) {
    throw new Error(`${name} must be ${allowZero ? "a" : "a nonzero"} u32 value.`);
  }
  return number;
}

export function parseTimestamp(value) {
  if (typeof value !== "string" || !/^(?:0x[0-9a-f]+|[0-9]+)$/i.test(value.trim())) {
    throw new Error("Timestamp must be a decimal integer or 0x-prefixed hexadecimal integer.");
  }
  const timestamp = BigInt(value.trim());
  if (timestamp < 0n || timestamp > 0xffffffffffffffffn) throw new Error("Timestamp is outside u64.");
  return timestamp;
}

export function parseCreator(value) {
  if (typeof value !== "string" || value.length > 15 || !/^[\x20-\x7e]*$/.test(value)) {
    throw new Error("Creator must contain 0 to 15 printable ASCII characters.");
  }
  const encoded = new Uint8Array(16);
  encoded.set(new TextEncoder().encode(value));
  return encoded;
}

export function parseMasterKey(pem) {
  if (typeof pem !== "string" || !pem.length || pem.length > 16384 || /[^\x00-\x7f]/.test(pem)) {
    throw new Error("Master-key PEM must be ASCII text, from 1 byte to 16 KiB.");
  }
  const lines = pem.replace(/\r\n/g, "\n").replace(/\n$/, "").split("\n");
  if (lines[0] !== "-----BEGIN SUF2 AES-256 MASTER KEY-----" || lines.at(-1) !== "-----END SUF2 AES-256 MASTER KEY-----") {
    throw new Error("Use a SUF2 AES-256 MASTER KEY PEM bundle, not a legacy AES key, signing key, JWK or raw key.");
  }
  const body = lines.slice(1, -1).join("");
  if (!/^[A-Za-z0-9+/]{55}=$/.test(body) || lines.slice(1, -1).join("\n") !== body) {
    throw new Error("Master-key PEM must contain one canonical base64 line.");
  }
  const payload = Uint8Array.from(atob(body), character => character.charCodeAt(0));
  try {
    if (btoa(Array.from(payload, byte => String.fromCharCode(byte)).join("")) !== body) {
      throw new Error("Master-key PEM must use canonical base64 encoding.");
    }
    if (payload.length !== 41 || new TextDecoder().decode(payload.subarray(0, 8)) !== "SUF2KMR1") {
      throw new Error("Master-key PEM must contain a 41-byte SUF2KMR1 bundle.");
    }
    if (payload[8] & ~1) throw new Error("Master-key PEM contains unsupported flags.");
    if (payload.subarray(9).every(byte => byte === 0)) throw new Error("K_master must not be all zero.");
    return { key: payload.slice(9), testOnly: Boolean(payload[8] & 1) };
  } finally {
    payload.fill(0);
  }
}

function pemBytes(pem) {
  if (typeof pem !== "string" || pem.length > 65536) throw new Error("Private key PEM must be at most 64 KiB.");
  const match = /^\s*-----BEGIN PRIVATE KEY-----\r?\n([A-Za-z0-9+/=\r\n]+)\r?\n-----END PRIVATE KEY-----\s*$/.exec(pem);
  if (!match) throw new Error("Use an unencrypted PKCS#8 PEM (BEGIN PRIVATE KEY), not SEC1 or an encrypted key.");
  const body = match[1].replace(/[\r\n]/g, "");
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(body) || !body.length) {
    throw new Error("Private key PEM contains invalid base64.");
  }
  return Uint8Array.from(atob(body), character => character.charCodeAt(0));
}

export async function validateSigningKeyPem(pem, crypto = globalThis.crypto) {
  if (!crypto?.subtle) throw new Error("WebCrypto is unavailable. Use HTTPS or localhost in a supported browser.");
  let der;
  try {
    der = pemBytes(pem);
    await crypto.subtle.importKey("pkcs8", der, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  } catch (error) {
    throw new Error("Supply a valid unencrypted PKCS#8 P-256 private key.", { cause: error });
  } finally {
    der?.fill(0);
  }
}

function lowSSignature(signature) {
  if (!(signature instanceof Uint8Array) || signature.length !== 64) {
    throw new Error("WebCrypto must return a 64-byte IEEE P1363 P-256 signature.");
  }
  const integer = bytes => BigInt(`0x${hex(bytes)}`);
  const r = integer(signature.subarray(0, 32));
  let s = integer(signature.subarray(32));
  if (r < 1n || r >= P256_ORDER || s < 1n || s >= P256_ORDER) throw new Error("Invalid ECDSA signature integers.");
  if (s > (P256_ORDER - 1n) / 2n) s = P256_ORDER - s;
  const result = signature.slice();
  result.set(Uint8Array.from(s.toString(16).padStart(64, "0").match(/../g), pair => Number.parseInt(pair, 16)), 32);
  return result;
}

function normalizeRegions(input) {
  if (!Array.isArray(input) || !input.length) throw new Error("Firmware must contain at least one included region.");
  const sorted = [...input].sort((a, b) => a.address - b.address);
  const regions = [];
  let includedBytes = 0;
  for (const region of sorted) {
    if (!region || !(region.bytes instanceof Uint8Array) || !region.bytes.length ||
        !Number.isInteger(region.address) || region.address < 0 ||
        region.address + region.bytes.length > ADDRESS_LIMIT) {
      throw new Error("Firmware region has an invalid address or byte range.");
    }
    includedBytes += region.bytes.length;
    if (includedBytes > MAX_BYTES) throw new Error("Included firmware bytes must not exceed 16 MiB.");
    const previous = regions.at(-1);
    if (previous) {
      const end = previous.address + previous.length;
      if (region.address < end) throw new Error("Firmware regions overlap.");
      if (region.address === end) {
        previous.parts.push(region.bytes);
        previous.length += region.bytes.length;
        continue;
      }
    }
    regions.push({ address: region.address, length: region.bytes.length, parts: [region.bytes] });
    if (regions.length > MAX_REGIONS) throw new Error(`This dashboard supports at most ${MAX_REGIONS} regions per package.`);
  }
  return {
    regions: regions.map(region => {
      const bytes = new Uint8Array(region.length);
      let offset = 0;
      for (const part of region.parts) {
        bytes.set(part, offset);
        offset += part.length;
      }
      return { address: region.address, bytes };
    }),
    includedBytes
  };
}

function writeU32(view, offset, value) {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) throw new Error("Numeric package field is outside u32.");
  view.setUint32(offset, value, true);
}

async function signManifest(manifest, keyPem, signingKeyId, crypto) {
  let der;
  let temporaryKey;
  let signingKey;
  try {
    der = pemBytes(keyPem);
    temporaryKey = await crypto.subtle.importKey("pkcs8", der, { name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
    const jwk = await crypto.subtle.exportKey("jwk", temporaryKey);
    delete jwk.d;
    temporaryKey = null;
    const coordinate = value => Uint8Array.from(atob(value.replace(/-/g, "+").replace(/_/g, "/") + "="), character => character.charCodeAt(0));
    const x = coordinate(jwk.x);
    const y = coordinate(jwk.y);
    if (x.length !== 32 || y.length !== 32) throw new Error("Signing key did not yield P-256 coordinates.");
    const publicPoint = new Uint8Array(65);
    publicPoint[0] = 4;
    publicPoint.set(x, 1);
    publicPoint.set(y, 33);
    signingKey = await crypto.subtle.importKey("pkcs8", der, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    der.fill(0);
    const signatureOffset = manifest.length - 64;
    const message = new Uint8Array(MANIFEST_DOMAIN.length + signatureOffset);
    message.set(MANIFEST_DOMAIN);
    message.set(manifest.subarray(0, signatureOffset), MANIFEST_DOMAIN.length);
    const signature = lowSSignature(new Uint8Array(await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" }, signingKey, message
    )));
    signingKey = null;
    manifest.set(signature, signatureOffset);
    const verifier = await crypto.subtle.importKey("raw", publicPoint, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    if (!await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" }, verifier, signature, message
    )) throw new Error(`Signing key does not match configured signing-key ID ${signingKeyId}.`);
  } catch (error) {
    if (error instanceof Error && /does not match|P-256|64-byte|signature integers/.test(error.message)) throw error;
    throw new Error("Unable to sign with this key. Supply a valid unencrypted PKCS#8 ECDSA P-256 private key.", { cause: error });
  } finally {
    der?.fill(0);
    temporaryKey = null;
    signingKey = null;
    keyPem = null;
  }
}

async function derivePackageKey(masterKey, salt, crypto) {
  const baseKey = await crypto.subtle.importKey("raw", masterKey, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({
    name: "HKDF", hash: "SHA-256", salt, info: PACKAGE_INFO
  }, baseKey, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
}

function blockAad(familyId, flags, masterKeyId, totalBlocks, blockNo, targetAddress, useful, salt) {
  const aad = new Uint8Array(AEAD_DOMAIN.length + 7 * 4 + 16);
  aad.set(AEAD_DOMAIN);
  const view = new DataView(aad.buffer);
  let offset = AEAD_DOMAIN.length;
  for (const value of [familyId, flags, masterKeyId, totalBlocks, blockNo, targetAddress, useful]) {
    writeU32(view, offset, value);
    offset += 4;
  }
  aad.set(salt, offset);
  return aad;
}

export async function packSigned({
  regions, image, base, productName, signingKeyId, familyId, securityVersion = 0,
  timestamp = 0n, creator = "", privateKeyPem, encryptionMode = "none", masterKeyPem,
  masterKeyId = 0
}, crypto = globalThis.crypto) {
  if (!crypto?.subtle) throw new Error("WebCrypto is unavailable. Use HTTPS or localhost in a supported browser.");
  if (!["none", "firmware", "all"].includes(encryptionMode)) throw new Error("Choose none, firmware only or all blocks for encryption.");
  if (encryptionMode !== "none" && typeof crypto.getRandomValues !== "function") {
    throw new Error("A cryptographically secure random generator is required for encryption.");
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
  const { regions: imageRegions, includedBytes } = normalized;
  const regionCount = imageRegions.length;
  const manifestLength = 120 + 40 * regionCount;
  const fragmentCount = Math.ceil(manifestLength / CONTENT_LIMIT);
  const chunks = [];
  for (const region of imageRegions) {
    for (let offset = 0; offset < region.bytes.length; offset += IMAGE_CHUNK) {
      chunks.push({
        address: region.address + offset,
        content: region.bytes.subarray(offset, Math.min(offset + IMAGE_CHUNK, region.bytes.length))
      });
    }
  }
  const totalBlocks = fragmentCount + chunks.length;
  if (totalBlocks > MAX_BLOCKS) throw new Error(`Package exceeds this dashboard's ${MAX_BLOCKS} block limit.`);
  const salt = new Uint8Array(16);
  const manifest = new Uint8Array(manifestLength);
  const manifestView = new DataView(manifest.buffer);
  manifest.set(new TextEncoder().encode("SUF2"));
  manifest.set(product, 4);
  writeU32(manifestView, 16, keyId);
  writeU32(manifestView, 20, regionCount);
  manifestView.setBigUint64(24, timestamp, true);
  manifest.set(creatorBytes, 32);
  writeU32(manifestView, 48, securityVersion);
  writeU32(manifestView, 52, familyId);

  for (let index = 0; index < regionCount; index++) {
    const region = imageRegions[index];
    const entry = 56 + 40 * index;
    writeU32(manifestView, entry, region.address);
    writeU32(manifestView, entry + 4, region.bytes.length);
    manifest.set(new Uint8Array(await crypto.subtle.digest("SHA-256", region.bytes)), entry + 8);
  }
  await signManifest(manifest, privateKeyPem, keyId, crypto);
  privateKeyPem = null;

  let masterBundle;
  let packageKey;
  let encryptionId = 0;
  if (encryptionMode !== "none") {
    encryptionId = parseIdentifier(String(masterKeyId), "Encryption master-key ID");
    masterBundle = parseMasterKey(masterKeyPem);
    masterKeyPem = null;
    try {
      crypto.getRandomValues(salt);
    } catch (error) {
      masterBundle.key.fill(0);
      throw new Error("Unable to generate a fresh package salt; no package was produced.", { cause: error });
    }
    try {
      packageKey = await derivePackageKey(masterBundle.key, salt, crypto);
    } catch (error) {
      throw new Error("Unable to derive the package encryption key; no package was produced.", { cause: error });
    } finally {
      masterBundle.key.fill(0);
    }
  }

  const bytes = new Uint8Array(totalBlocks * 512);
  const blocks = [];
  for (let offset = 0; offset < manifest.length; offset += CONTENT_LIMIT) {
    const content = manifest.subarray(offset, Math.min(offset + CONTENT_LIMIT, manifest.length));
    blocks.push({ type: "manifest", address: offset, content });
  }
  for (const chunk of chunks) blocks.push({ type: "image", ...chunk });

  let encryptedBlocks = 0;
  for (let blockNo = 0; blockNo < blocks.length; blockNo++) {
    const block = blocks[blockNo];
    const encrypted = encryptionMode === "all" || (encryptionMode === "firmware" && block.type === "image");
    const flags = block.type === "manifest" ? (encrypted ? 11 : 10) : (encrypted ? 9 : 8);
    const useful = block.content.length;
    const outputOffset = blockNo * 512;
    const view = new DataView(bytes.buffer, outputOffset, 512);
    writeU32(view, 0, 0x32465553);
    writeU32(view, 4, 0x9e5d5157);
    writeU32(view, 8, 0x2001);
    writeU32(view, 12, block.address);
    writeU32(view, 16, 4 * Math.ceil((44 + useful) / 4));
    writeU32(view, 20, blockNo);
    writeU32(view, 24, totalBlocks);
    writeU32(view, 28, familyId);
    writeU32(view, 32, useful);
    writeU32(view, 36, flags);
    writeU32(view, 40, encrypted ? encryptionId : 0);
    if (encrypted) bytes.set(salt, outputOffset + 44);
    if (encrypted) {
      const nonce = new Uint8Array(12);
      new DataView(nonce.buffer).setUint32(0, blockNo, true);
      let sealed;
      try {
        sealed = new Uint8Array(await crypto.subtle.encrypt({
          name: "AES-GCM", iv: nonce,
          additionalData: blockAad(familyId, flags, encryptionId, totalBlocks, blockNo, block.address, useful, salt),
          tagLength: 128
        }, packageKey, block.content));
      } catch (error) {
        throw new Error(`AES-GCM encryption failed for block ${blockNo}; no package was produced.`, { cause: error });
      }
      if (sealed.length !== useful + 16) throw new Error("AES-GCM returned an invalid ciphertext/tag length.");
      bytes.set(sealed.subarray(useful), outputOffset + 60);
      bytes.set(sealed.subarray(0, useful), outputOffset + 76);
      encryptedBlocks++;
    } else {
      bytes.set(block.content, outputOffset + 76);
    }
    view.setUint32(508, 0x0ab16f30, true);
  }
  masterBundle?.key.fill(0);
  return {
    bytes, manifest, regions: imageRegions, includedBytes, regionCount, chunkCount: chunks.length,
    fragmentCount, totalBlocks, signingKeyId: keyId, familyId, encryptionMode,
    encryptedBlocks, encryptionMasterKeyId: encryptionId, encryptionTestOnly: masterBundle?.testOnly ?? false
  };
}

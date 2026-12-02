// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import { BLOCK_SIZE, MAGIC_END, MAGIC_START_1 } from "../format/uf2.js";
import { OUTER_FLAGS, SUF2_MAGIC_START } from "../format/suf2.js";
import { parseMasterKey } from "../keys/master-key.js";
import { MAX_BLOCKS } from "../format/limits.js";
import { parseIdentifier } from "./metadata.js";
import { writeU32 } from "./binary.js";

const AEAD_DOMAIN = new TextEncoder().encode("SUF2-PACKAGE-BLOCK-AEAD\0");
const PACKAGE_INFO = new TextEncoder().encode("SUF2-PACKAGE-AEAD-v1");
const IMAGE_CHUNK = 256;
const CONTENT_LIMIT = 432;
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

export function packageBlockCount(regions, manifestLength) {
  const imageBlocks = regions.reduce((count, region) =>
    count + Math.ceil(region.bytes.length / IMAGE_CHUNK), 0);
  const totalBlocks = Math.ceil(manifestLength / CONTENT_LIMIT) + imageBlocks;
  if (totalBlocks > MAX_BLOCKS) throw new Error(`Package exceeds this dashboard's ${MAX_BLOCKS} block limit.`);
  return totalBlocks;
}

export async function encodePackage({
  manifest, regions, familyId, encryptionMode, masterKeyPem, masterKeyId
}, crypto) {
  const totalBlocks = packageBlockCount(regions, manifest.length);
  const chunks = [];
  for (const region of regions) {
    for (let offset = 0; offset < region.bytes.length; offset += IMAGE_CHUNK) {
      chunks.push({
        address: region.address + offset,
        content: region.bytes.subarray(offset, Math.min(offset + IMAGE_CHUNK, region.bytes.length))
      });
    }
  }
  const fragmentCount = Math.ceil(manifest.length / CONTENT_LIMIT);
  const salt = new Uint8Array(16);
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

  const bytes = new Uint8Array(totalBlocks * BLOCK_SIZE);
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
    const outputOffset = blockNo * BLOCK_SIZE;
    const view = new DataView(bytes.buffer, outputOffset, BLOCK_SIZE);
    writeU32(view, 0, SUF2_MAGIC_START);
    writeU32(view, 4, MAGIC_START_1);
    writeU32(view, 8, OUTER_FLAGS);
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
    view.setUint32(508, MAGIC_END, true);
  }
  masterBundle?.key.fill(0);
  return {
    bytes, chunkCount: chunks.length, fragmentCount, totalBlocks, encryptedBlocks,
    encryptionMasterKeyId: encryptionId, encryptionTestOnly: masterBundle?.testOnly ?? false
  };
}

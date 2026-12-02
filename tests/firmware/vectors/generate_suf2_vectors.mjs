#!/usr/bin/env node
// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
// Published test material only. Regeneration is explicit; tests use frozen output.
import fs from "node:fs";
import { createHash, createPublicKey, webcrypto } from "node:crypto";
import { fileURLToPath } from "node:url";
import { packSigned } from "../../../host/direct/web/core/output/index.js";

globalThis.crypto ??= webcrypto;
const repo = new URL("../../../", import.meta.url);
const signingKey = fs.readFileSync(new URL("secret/signing-private.pem", repo), "utf8");
const jwk = createPublicKey(signingKey).export({ format: "jwk" });
const point = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")]);
const master = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
const payload = Buffer.concat([Buffer.from("SUF2KMR1"), Buffer.from([1]), master]);
const masterKeyPem = `-----BEGIN SUF2 AES-256 MASTER KEY-----\n${payload.toString("base64")}\n-----END SUF2 AES-256 MASTER KEY-----`;

// Test-only blockization exercises valid choices not offered by the dashboard UI.
async function reblock(manifest, regions, mode, masterKeyId, layout = {}) {
  const chunks = [];
  let offset = 0;
  const manifestEnds = layout.manifestEnds ??
    (mode === "selective" ? [3, 19, 21, 59, 95, manifest.length] : [manifest.length]);
  for (const end of manifestEnds) {
    if (end <= offset || end > manifest.length) throw new Error("Invalid manifest fragment layout");
    chunks.push({ address: offset, manifest: true, content: manifest.subarray(offset, end) });
    offset = end;
  }
  if (offset !== manifest.length) throw new Error("Manifest fragments do not cover the manifest");
  const imageChunkSize = layout.imageChunkSize ?? 432;
  for (const region of regions) {
    for (let offset = 0; offset < region.bytes.length; offset += imageChunkSize) {
      chunks.push({
        address: region.address + offset, manifest: false,
        content: region.bytes.subarray(offset, offset + imageChunkSize)
      });
    }
  }
  const order = layout.order ?? chunks.map((_, index) => index);
  if (order.length !== chunks.length || new Set(order).size !== chunks.length ||
      order.some(index => index < 0 || index >= chunks.length)) {
    throw new Error("Block order must be a permutation of the fixture blocks");
  }
  const orderedChunks = order.map(index => chunks[index]);
  const salt = webcrypto.getRandomValues(new Uint8Array(16));
  const baseKey = await webcrypto.subtle.importKey("raw", master, "HKDF", false, ["deriveKey"]);
  const key = await webcrypto.subtle.deriveKey({
    name: "HKDF", hash: "SHA-256", salt, info: Buffer.from("SUF2-PACKAGE-AEAD-v1")
  }, baseKey, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const blocks = [];
  for (const [number, chunk] of orderedChunks.entries()) {
    const encrypted = mode === "all" || (mode === "manifest" && chunk.manifest) ||
      (mode === "selective" && number % 2 === 0);
    const flags = 8 + (chunk.manifest ? 2 : 0) + (encrypted ? 1 : 0);
    const block = Buffer.alloc(512);
    const fields = [0x32465553, 0x9e5d5157, 0x2001, chunk.address,
      4 * Math.ceil((44 + chunk.content.length) / 4), number, chunks.length,
      0x12345678, chunk.content.length, flags];
    fields.forEach((value, index) => block.writeUInt32LE(value, 4 * index));
    block.writeUInt32LE(0x0ab16f30, 508);
    if (encrypted) {
      block.writeUInt32LE(masterKeyId, 40);
      block.set(salt, 44);
      const aad = Buffer.alloc(68);
      const aadDomain = number === layout.wrongAadIndex
        ? "SUF2-BLOCK-AEAD\0" : "SUF2-PACKAGE-BLOCK-AEAD\0";
      aad.write(aadDomain);
      [0x12345678, flags, masterKeyId, chunks.length, number, chunk.address, chunk.content.length]
        .forEach((value, index) => aad.writeUInt32LE(value, 24 + 4 * index));
      aad.set(salt, 52);
      const iv = Buffer.alloc(12);
      iv.writeUInt32LE(number + (number === layout.wrongNonceIndex ? 1 : 0));
      const sealed = new Uint8Array(await webcrypto.subtle.encrypt({
        name: "AES-GCM", iv, additionalData: aad, tagLength: 128
      }, key, chunk.content));
      if (number === layout.badTagIndex) sealed[sealed.length - 1] ^= 1;
      block.set(sealed.subarray(0, chunk.content.length), 76);
      block.set(sealed.subarray(chunk.content.length), 60);
    } else {
      block.set(chunk.content, 76);
    }
    blocks.push(block);
  }
  return Buffer.concat(blocks);
}

const vectors = [];
for (const {
  name, mode, lengths, signingId = 1, masterId = 1, custom = false,
  baseAddress = 0x10020000,
  reblockOptions, expectedResult, failureStage
} of [
  { name: "signed-short", mode: "none", lengths: [17] },
  { name: "firmware-sparse", mode: "firmware", lengths: [257, 12] },
  { name: "all-four", mode: "all", lengths: [1, 256, 432, 17] },
  { name: "all-eight-fragmented", mode: "all", lengths: [1, 12, 256, 257, 17, 31, 1, 3] },
  { name: "selective-fragmented", mode: "selective", lengths: [600, 12], custom: true },
  { name: "manifest-only", mode: "manifest", lengths: [17], custom: true },
  { name: "signed-full-image", mode: "none", lengths: [432], custom: true },
  { name: "encrypted-full-image", mode: "all", lengths: [432], custom: true },
  {
    name: "fragmented-interleaved-image-zero", mode: "all", lengths: [300], custom: true,
    baseAddress: 0x08000000,
    reblockOptions: { manifestEnds: [80, 160], imageChunkSize: 256, order: [2, 1, 3, 0] }
  },
  {
    name: "fragmented-interleaved-image-zero-signed", mode: "none", lengths: [300], custom: true,
    baseAddress: 0x08000000,
    reblockOptions: { manifestEnds: [80, 160], imageChunkSize: 256, order: [2, 1, 3, 0] }
  },
  {
    name: "bad-tag", mode: "all", lengths: [300], custom: true,
    baseAddress: 0x08000000,
    expectedResult: "reject", failureStage: "GCM",
    reblockOptions: { manifestEnds: [80, 160], imageChunkSize: 256, order: [2, 1, 3, 0], badTagIndex: 0 }
  },
  {
    name: "wrong-nonce", mode: "all", lengths: [300], custom: true,
    baseAddress: 0x08000000,
    expectedResult: "reject", failureStage: "GCM",
    reblockOptions: { manifestEnds: [80, 160], imageChunkSize: 256, order: [2, 1, 3, 0], wrongNonceIndex: 0 }
  },
  {
    name: "wrong-aad-domain", mode: "all", lengths: [300], custom: true,
    baseAddress: 0x08000000,
    expectedResult: "reject", failureStage: "GCM",
    reblockOptions: { manifestEnds: [80, 160], imageChunkSize: 256, order: [2, 1, 3, 0], wrongAadIndex: 0 }
  },
  { name: "alternate-key-ids", mode: "all", lengths: [17], signingId: 7, masterId: 13, custom: true },
  { name: "maximum-key-ids", mode: "all", lengths: [17], signingId: 0xffffffff, masterId: 0xffffffff, custom: true }
]) {
  const regions = lengths.map((length, index) => ({
    address: baseAddress + index * 4096,
    bytes: Uint8Array.from({ length }, (_, i) => (i * 31 + index * 7 + 5) & 255)
  }));
  const result = await packSigned({
    regions, productName: "suf2 test", signingKeyId: signingId, familyId: 0x12345678,
    privateKeyPem: signingKey, encryptionMode: custom ? "none" : mode,
    masterKeyPem, masterKeyId: masterId
  });
  const vector = {
    name, encryption: mode, signing_key_id: signingId, master_key_id: masterId,
    regions: regions.map(region => ({
      address: region.address, plaintext_hex: Buffer.from(region.bytes).toString("hex"),
      sha256: createHash("sha256").update(region.bytes).digest("hex")
    })),
    package_hex: Buffer.from(custom
      ? await reblock(result.manifest, regions, mode, masterId, reblockOptions) : result.bytes).toString("hex"),
    manifest_hex: Buffer.from(result.manifest).toString("hex")
  };
  if (expectedResult) {
    vector.expected_result = expectedResult;
    vector.failure_stage = failureStage;
  }
  vectors.push(vector);
}
const output = {
  provenance: "Dashboard packSigned / WebCrypto with test-only WebCrypto reblocking for custom transport; frozen public test-only vectors, not generated by the C verifier or Python firmware producer.",
  signing_key_id: 1, public_key_hex: point.toString("hex"),
  master_key_id: 1, test_master_hex: master.toString("hex"), vectors
};
const destination = process.argv[2] ?? fileURLToPath(new URL("tests/firmware/vectors/dashboard.json", repo));
fs.mkdirSync(new URL("tests/firmware/vectors/", repo), { recursive: true });
fs.writeFileSync(destination, `${JSON.stringify(output, null, 2)}\n`);

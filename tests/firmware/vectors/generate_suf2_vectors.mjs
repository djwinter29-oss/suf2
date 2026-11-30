#!/usr/bin/env node
// Published test material only. Regeneration is explicit; tests use frozen output.
import fs from "node:fs";
import { createHash, createPublicKey, webcrypto } from "node:crypto";
import { fileURLToPath } from "node:url";
import { packSigned } from "../../../host/direct/web/js/core/packer.js";

globalThis.crypto ??= webcrypto;
const repo = new URL("../../../", import.meta.url);
const signingKey = fs.readFileSync(new URL("secret/signing-private.pem", repo), "utf8");
const jwk = createPublicKey(signingKey).export({ format: "jwk" });
const point = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, "base64url"), Buffer.from(jwk.y, "base64url")]);
const master = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
const payload = Buffer.concat([Buffer.from("SUF2KMR1"), Buffer.from([1]), master]);
const masterKeyPem = `-----BEGIN SUF2 AES-256 MASTER KEY-----\n${payload.toString("base64")}\n-----END SUF2 AES-256 MASTER KEY-----`;

// Test-only blockization exercises valid choices not offered by the dashboard UI.
async function reblock(manifest, regions, mode, masterKeyId) {
  const chunks = [];
  let offset = 0;
  for (const end of mode === "selective" ? [3, 19, 21, 59, 95, manifest.length] : [manifest.length]) {
    chunks.push({ address: offset, manifest: true, content: manifest.subarray(offset, end) });
    offset = end;
  }
  for (const region of regions) {
    for (let offset = 0; offset < region.bytes.length; offset += 432) {
      chunks.push({
        address: region.address + offset, manifest: false,
        content: region.bytes.subarray(offset, offset + 432)
      });
    }
  }
  const salt = webcrypto.getRandomValues(new Uint8Array(16));
  const baseKey = await webcrypto.subtle.importKey("raw", master, "HKDF", false, ["deriveKey"]);
  const key = await webcrypto.subtle.deriveKey({
    name: "HKDF", hash: "SHA-256", salt, info: Buffer.from("SUF2-PACKAGE-AEAD-v1")
  }, baseKey, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const blocks = [];
  for (const [number, chunk] of chunks.entries()) {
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
      aad.write("SUF2-PACKAGE-BLOCK-AEAD\0");
      [0x12345678, flags, masterKeyId, chunks.length, number, chunk.address, chunk.content.length]
        .forEach((value, index) => aad.writeUInt32LE(value, 24 + 4 * index));
      aad.set(salt, 52);
      const iv = Buffer.alloc(12);
      iv.writeUInt32LE(number);
      const sealed = new Uint8Array(await webcrypto.subtle.encrypt({
        name: "AES-GCM", iv, additionalData: aad, tagLength: 128
      }, key, chunk.content));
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
for (const { name, mode, lengths, signingId = 1, masterId = 1, custom = false } of [
  { name: "signed-short", mode: "none", lengths: [17] },
  { name: "firmware-sparse", mode: "firmware", lengths: [257, 12] },
  { name: "all-four", mode: "all", lengths: [1, 256, 432, 17] },
  { name: "all-eight-fragmented", mode: "all", lengths: [1, 12, 256, 257, 17, 31, 1, 3] },
  { name: "selective-fragmented", mode: "selective", lengths: [600, 12], custom: true },
  { name: "manifest-only", mode: "manifest", lengths: [17], custom: true },
  { name: "signed-full-image", mode: "none", lengths: [432], custom: true },
  { name: "encrypted-full-image", mode: "all", lengths: [432], custom: true },
  { name: "alternate-key-ids", mode: "all", lengths: [17], signingId: 7, masterId: 13, custom: true },
  { name: "maximum-key-ids", mode: "all", lengths: [17], signingId: 0xffffffff, masterId: 0xffffffff, custom: true }
]) {
  const regions = lengths.map((length, index) => ({
    address: 0x10020000 + index * 4096,
    bytes: Uint8Array.from({ length }, (_, i) => (i * 31 + index * 7 + 5) & 255)
  }));
  const result = await packSigned({
    regions, productName: "suf2 test", signingKeyId: signingId, familyId: 0x12345678,
    privateKeyPem: signingKey, encryptionMode: custom ? "none" : mode,
    masterKeyPem, masterKeyId: masterId
  });
  vectors.push({
    name, encryption: mode, signing_key_id: signingId, master_key_id: masterId,
    regions: regions.map(region => ({
      address: region.address, plaintext_hex: Buffer.from(region.bytes).toString("hex"),
      sha256: createHash("sha256").update(region.bytes).digest("hex")
    })),
    package_hex: Buffer.from(custom
      ? await reblock(result.manifest, regions, mode, masterId) : result.bytes).toString("hex"),
    manifest_hex: Buffer.from(result.manifest).toString("hex")
  });
}
const output = {
  provenance: "Dashboard packSigned / WebCrypto with test-only WebCrypto reblocking for custom transport; frozen public test-only vectors, not generated by the C verifier or Python firmware producer.",
  signing_key_id: 1, public_key_hex: point.toString("hex"),
  master_key_id: 1, test_master_hex: master.toString("hex"), vectors
};
const destination = process.argv[2] ?? fileURLToPath(new URL("tests/firmware/vectors/dashboard.json", repo));
fs.mkdirSync(new URL("tests/firmware/vectors/", repo), { recursive: true });
fs.writeFileSync(destination, `${JSON.stringify(output, null, 2)}\n`);

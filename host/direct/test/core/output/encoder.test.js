// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { packSigned } from "../../../web/core/output/package.js";
import { DEMO_PRIVATE_KEY_PEM } from "../../../web/ui/demo-key.js";
import { encoder, FAMILY, SIGNING_ID, MASTER_ID, zero, createKey } from "../../fixtures.js";

const u32 = number => {
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32LE(number);
  return bytes;
};

function masterPem(payload) {
  const body = Buffer.from(payload).toString("base64");
  return `-----BEGIN SUF2 AES-256 MASTER KEY-----\n${body}\n-----END SUF2 AES-256 MASTER KEY-----\n`;
}

function createMasterFixture() {
  const key = webcrypto.getRandomValues(new Uint8Array(32));
  const payload = new Uint8Array(41);
  payload.set(encoder.encode("SUF2KMR1"));
  payload[8] = 1;
  payload.set(key, 9);
  return { key, payload, pem: masterPem(payload) };
}

test("manifest fragments cover manifests larger than one transport block", async () => {
  const key = await createKey();
  const regions = Array.from({ length: 9 }, (_, index) => ({
    address: 0x1000 + index * 2, bytes: new Uint8Array([index])
  }));
  const result = await packSigned({
    regions, productName: "FRAG", signingKeyId: SIGNING_ID, familyId: FAMILY,
    privateKeyPem: key.pem
  }, webcrypto);
  assert.equal(result.manifest.length, 480);
  assert.equal(result.fragmentCount, 2);
  assert.equal(result.chunkCount, 9);
  assert.equal(result.totalBlocks, 11);
  const first = result.bytes.subarray(0, 512);
  const second = result.bytes.subarray(512, 1024);
  assert.equal(new DataView(first.buffer).getUint32(32, true), 432);
  assert.equal(new DataView(first.buffer).getUint32(12, true), 0);
  assert.equal(new DataView(second.buffer, second.byteOffset, 512).getUint32(32, true), 48);
  assert.equal(new DataView(second.buffer, second.byteOffset, 512).getUint32(12, true), 432);
  assert.deepEqual(
    Buffer.concat([first.subarray(76, 508), second.subarray(76, 76 + 48)]),
    Buffer.from(result.manifest)
  );
  const signingKey = await webcrypto.subtle.exportKey("jwk", key.publicKey);
  const publicPoint = Uint8Array.from(Buffer.concat([
    Buffer.from([4]),
    Buffer.from(signingKey.x.replace(/-/g, "+").replace(/_/g, "/"), "base64"),
    Buffer.from(signingKey.y.replace(/-/g, "+").replace(/_/g, "/"), "base64")
  ]));
  const verifier = await webcrypto.subtle.importKey("raw", publicPoint,
    { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const signatureOffset = result.manifest.length - 64;
  const signedMessage = Buffer.concat([
    Buffer.from("SUF2-REGION-MANIFEST\0"), result.manifest.subarray(0, signatureOffset)
  ]);
  assert.equal(await webcrypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" },
    verifier, result.manifest.subarray(signatureOffset), signedMessage), true);
});

test("encrypted modes use one HKDF-derived package key, implicit block nonces and exact AAD", async () => {
  const fixture = createMasterFixture();
  const source = Uint8Array.from({ length: 257 }, (_, index) => index & 255);
  const regions = [{ address: 0x08004000, bytes: source }];
  const hkdfKey = await webcrypto.subtle.importKey("raw", fixture.key, "HKDF", false, ["deriveKey"]);
  for (const encryptionMode of ["firmware", "all"]) {
    const randomCalls = [];
    const crypto = {
      subtle: webcrypto.subtle,
      getRandomValues(bytes) {
        webcrypto.getRandomValues(bytes);
        randomCalls.push(bytes);
        return bytes;
      }
    };
    const result = await packSigned({
      regions, productName: "APP", signingKeyId: SIGNING_ID, familyId: FAMILY,
      privateKeyPem: DEMO_PRIVATE_KEY_PEM, encryptionMode, masterKeyId: MASTER_ID,
      masterKeyPem: fixture.pem
    }, crypto);
    assert.equal(result.fragmentCount, 1);
    assert.equal(result.chunkCount, 2);
    assert.equal(result.totalBlocks, 3);
    assert.equal(result.encryptedBlocks, encryptionMode === "all" ? 3 : 2);
    assert.equal(randomCalls.length, 1);
    const firstEncryptedBlock = encryptionMode === "all" ? 0 : 1;
    const salt = result.bytes.subarray(firstEncryptedBlock * 512 + 44, firstEncryptedBlock * 512 + 60);
    const packageKey = await webcrypto.subtle.deriveKey({
      name: "HKDF", hash: "SHA-256", salt, info: encoder.encode("SUF2-PACKAGE-AEAD-v1")
    }, hkdfKey, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
    const recovered = [];
    for (let blockNo = 0; blockNo < result.totalBlocks; blockNo++) {
      const block = result.bytes.subarray(blockNo * 512, (blockNo + 1) * 512);
      const view = new DataView(block.buffer, block.byteOffset, block.byteLength);
      const useful = view.getUint32(32, true);
      const flags = view.getUint32(36, true);
      const target = view.getUint32(12, true);
      const encrypted = encryptionMode === "all" || flags === 9;
      assert.equal(flags, blockNo === 0 ? (encryptionMode === "all" ? 11 : 10) : 9);
      assert.equal(view.getUint32(40, true), encrypted ? MASTER_ID : 0);
      const contentOffset = 76;
      let content;
      if (encrypted) {
        const nonce = new Uint8Array(12);
        new DataView(nonce.buffer).setUint32(0, blockNo, true);
        assert.deepEqual(block.subarray(44, 60), salt);
        const aad = Buffer.concat([
          Buffer.from("SUF2-PACKAGE-BLOCK-AEAD\0"), u32(FAMILY), u32(flags), u32(MASTER_ID),
          u32(result.totalBlocks), u32(blockNo), u32(target), u32(useful), Buffer.from(salt)
        ]);
        assert.equal(aad.length, 68);
        const ciphertextAndTag = Buffer.concat([
          block.subarray(contentOffset, contentOffset + useful), block.subarray(60, 76)
        ]);
        content = new Uint8Array(await webcrypto.subtle.decrypt({
          name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128
        }, packageKey, ciphertextAndTag));
        const tampered = Buffer.from(aad);
        tampered[27] ^= 1;
        await assert.rejects(webcrypto.subtle.decrypt({
          name: "AES-GCM", iv: nonce, additionalData: tampered, tagLength: 128
        }, packageKey, ciphertextAndTag));
      } else {
        zero(block.subarray(44, 76));
        content = block.subarray(contentOffset, contentOffset + useful);
      }
      if (blockNo === 0) assert.deepEqual(content, result.manifest);
      else recovered.push(content);
    }
    assert.deepEqual(new Uint8Array(Buffer.concat(recovered)), source);
  }
});

test("encoding reports bounded monotonic progress through the final block", async () => {
  const updates = [];
  const result = await packSigned({
    regions: [
      { address: 0x1000, bytes: new Uint8Array(512 * 256 + 1) },
      ...Array.from({ length: 8 }, (_, index) => ({
        address: 0x40000 + index * 2, bytes: new Uint8Array([index])
      }))
    ],
    productName: "PROGRESS", signingKeyId: SIGNING_ID, familyId: FAMILY,
    privateKeyPem: DEMO_PRIVATE_KEY_PEM,
    onProgress: update => updates.push(update)
  }, webcrypto);
  assert.equal(result.fragmentCount, 2);
  assert.deepEqual(updates[0], { completedBlocks: 0, totalBlocks: result.totalBlocks });
  assert.deepEqual(updates.at(-1), {
    completedBlocks: result.totalBlocks, totalBlocks: result.totalBlocks
  });
  assert.ok(updates.length < 10, "Progress must be batched rather than reported for every block.");
  for (let index = 1; index < updates.length; index++) {
    assert.ok(updates[index].completedBlocks > updates[index - 1].completedBlocks);
    assert.equal(updates[index].totalBlocks, result.totalBlocks);
  }
});

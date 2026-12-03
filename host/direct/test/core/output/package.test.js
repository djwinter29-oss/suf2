// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { MAX_BYTES } from "../../../web/core/format/limits.js";
import { packSigned } from "../../../web/core/output/package.js";
import { DEMO_PRIVATE_KEY_PEM, DEMO_MASTER_KEY_PEM } from "../../../web/ui/demo-key.js";
import { FAMILY, MASTER_ID, createKey } from "../../fixtures.js";

test("packer rejects invalid signed metadata, overlapping ranges and missing master-key configuration", async () => {
  const key = await createKey();
  const args = {
    regions: [{ address: 0x1000, bytes: new Uint8Array([1]) }],
    productName: "TEST", signingKeyId: 1, familyId: FAMILY, privateKeyPem: key.pem
  };
  await assert.rejects(packSigned({ ...args, signingKeyId: 0 }, webcrypto), /Signing-key ID/);
  await assert.rejects(packSigned({ ...args, familyId: -1 }, webcrypto), /Family ID/);
  await assert.rejects(packSigned({ ...args, securityVersion: 0x100000000 }, webcrypto), /Security version/);
  await assert.rejects(packSigned({ ...args, timestamp: -1n }, webcrypto), /unsigned u64/);
  await assert.rejects(packSigned({
    ...args, regions: [
      { address: 0x1000, bytes: new Uint8Array([1, 2]) },
      { address: 0x1001, bytes: new Uint8Array([3]) }
    ]
  }, webcrypto), /overlap/);
  await assert.rejects(packSigned({
    ...args, encryptionMode: "all", masterKeyId: 0, masterKeyPem: DEMO_MASTER_KEY_PEM
  }, webcrypto), /Encryption master-key ID/);
  await assert.rejects(packSigned({
    ...args, encryptionMode: "all", masterKeyId: MASTER_ID
  }, webcrypto), /Master-key PEM/);
});

test("packer rejects invalid configuration and package budgets before invoking crypto", async () => {
  const crypto = {
    subtle: new Proxy({}, {
      get() { assert.fail("Invalid requests must not invoke WebCrypto."); }
    }),
    getRandomValues() { assert.fail("Invalid requests must not consume randomness."); }
  };
  const args = {
    image: new Uint8Array([1]), base: 0x1000,
    productName: "TEST", signingKeyId: 1, familyId: FAMILY,
    privateKeyPem: DEMO_PRIVATE_KEY_PEM
  };
  for (const [options, message] of [
    [{ onProgress: true }, /Progress callback/],
    [{ encryptionMode: "all", masterKeyId: 0, masterKeyPem: DEMO_MASTER_KEY_PEM }, /Encryption master-key ID/],
    [{ encryptionMode: "all", masterKeyId: MASTER_ID }, /Master-key PEM/],
    [{ encryptionMode: "firmware", masterKeyId: MASTER_ID, masterKeyPem: "invalid" }, /MASTER KEY/],
    [{ image: new Uint8Array(MAX_BYTES) }, /65536 block limit/],
    [{
      regions: Array.from({ length: 1025 }, (_, index) => ({
        address: index * 2, bytes: new Uint8Array([1])
      }))
    }, /1024 regions/]
  ]) {
    await assert.rejects(packSigned({ ...args, ...options }, crypto), message);
  }
});

test("packer includes manifest blocks when accepting the exact block budget", async () => {
  const image = new Uint8Array(MAX_BYTES - 256);
  let progressUpdates = 0;
  const result = await packSigned({
    image, base: 0, productName: "TEST", signingKeyId: 1, familyId: FAMILY,
    privateKeyPem: DEMO_PRIVATE_KEY_PEM,
    onProgress() { progressUpdates++; }
  }, webcrypto);
  assert.equal(result.totalBlocks, 65536);
  assert.equal(result.bytes.length, 65536 * 512);
  assert.deepEqual(result.regions[0].bytes, image);
  assert.ok(progressUpdates <= 22, "Even a maximum-sized package must use coarse progress updates.");
});

test("packer snapshots caller-owned regions before asynchronous signing and encoding", async () => {
  const image = new Uint8Array([1, 2, 3]);
  let signalDigestStarted;
  const digestStarted = new Promise(resolve => { signalDigestStarted = resolve; });
  let releaseDigest;
  const digestGate = new Promise(resolve => { releaseDigest = resolve; });
  const crypto = {
    subtle: {
      importKey(...args) {
        return webcrypto.subtle.importKey(...args);
      },
      async digest(...args) {
        const digest = await webcrypto.subtle.digest(...args);
        signalDigestStarted();
        await digestGate;
        return digest;
      },
      sign(...args) {
        return webcrypto.subtle.sign(...args);
      }
    }
  };
  const pending = packSigned({
    regions: [{ address: 0x1000, bytes: image }],
    productName: "TEST", signingKeyId: 1, familyId: FAMILY,
    privateKeyPem: DEMO_PRIVATE_KEY_PEM
  }, crypto);

  await digestStarted;
  image[0] = 0xff;
  releaseDigest();
  const result = await pending;
  assert.deepEqual(result.regions[0].bytes, new Uint8Array([1, 2, 3]));
  const imageOffset = result.fragmentCount * 512 + 76;
  assert.deepEqual(result.bytes.subarray(imageOffset, imageOffset + 3), new Uint8Array([1, 2, 3]));
});

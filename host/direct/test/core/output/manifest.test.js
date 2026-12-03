// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { packSigned } from "../../../web/core/output/package.js";
import { hex } from "../../../web/core/output/metadata.js";
import { encoder, FAMILY, SIGNING_ID, zero, createKey } from "../../fixtures.js";

const P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const signingCrypto = {
  subtle: {
    importKey(...args) {
      if (args[0] === "pkcs8") assert.equal(args[3], false);
      return webcrypto.subtle.importKey(...args);
    },
    exportKey() {
      assert.fail("manifest signing must not export private-key material");
    },
    digest(...args) {
      return webcrypto.subtle.digest(...args);
    },
    sign(...args) {
      return webcrypto.subtle.sign(...args);
    },
    verify() {
      assert.fail("manifest signing must not self-verify against a derived key");
    }
  }
};

test("signed sparse package has canonical manifest, region digests and SUF2 block layout", async () => {
  const key = await createKey();
  const regions = [
    { address: 0x08000000, bytes: new Uint8Array([0, 1, 2]) },
    { address: 0x1fff0000, bytes: new Uint8Array([3, 4]) }
  ];
  const result = await packSigned({
    regions, productName: "SENSOR-A", signingKeyId: SIGNING_ID,
    familyId: FAMILY, securityVersion: 0x10203040, timestamp: 0x010203040506n,
    creator: "build", privateKeyPem: key.pem
  }, signingCrypto);
  assert.equal(result.manifest.length, 200);
  assert.equal(result.totalBlocks, 3);
  assert.equal(result.bytes.length, 3 * 512);

  const manifest = result.manifest;
  const mv = new DataView(manifest.buffer);
  assert.equal(new TextDecoder().decode(manifest.subarray(0, 4)), "SUF2");
  assert.deepEqual(manifest.subarray(4, 16), Uint8Array.from([...encoder.encode("SENSOR-A"), 0, 0, 0, 0]));
  assert.equal(mv.getUint32(16, true), SIGNING_ID);
  assert.equal(mv.getUint32(20, true), 2);
  assert.equal(mv.getBigUint64(24, true), 0x010203040506n);
  assert.deepEqual(manifest.subarray(32, 48), Uint8Array.from([...encoder.encode("build"), ...new Uint8Array(11)]));
  assert.equal(mv.getUint32(48, true), 0x10203040);
  assert.equal(mv.getUint32(52, true), FAMILY);
  for (let index = 0; index < regions.length; index++) {
    const region = regions[index];
    const offset = 56 + 40 * index;
    assert.equal(mv.getUint32(offset, true), region.address);
    assert.equal(mv.getUint32(offset + 4, true), region.bytes.length);
    assert.deepEqual(manifest.subarray(offset + 8, offset + 40),
      new Uint8Array(await webcrypto.subtle.digest("SHA-256", region.bytes)));
  }
  const signatureOffset = manifest.length - 64;
  const signature = manifest.subarray(signatureOffset);
  const s = BigInt(`0x${hex(signature.subarray(32))}`);
  assert.ok(s <= (P256_ORDER - 1n) / 2n);
  const message = Buffer.concat([Buffer.from("SUF2-REGION-MANIFEST\0"), manifest.subarray(0, signatureOffset)]);
  assert.equal(await webcrypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key.publicKey, signature, message), true);

  const expected = [
    { type: 10, address: 0, content: manifest },
    { type: 8, address: 0x08000000, content: regions[0].bytes },
    { type: 8, address: 0x1fff0000, content: regions[1].bytes }
  ];
  for (let blockNo = 0; blockNo < expected.length; blockNo++) {
    const block = result.bytes.subarray(blockNo * 512, (blockNo + 1) * 512);
    const view = new DataView(block.buffer, block.byteOffset, block.byteLength);
    const { type, address, content } = expected[blockNo];
    assert.equal(view.getUint32(0, true), 0x32465553);
    assert.equal(view.getUint32(4, true), 0x9e5d5157);
    assert.equal(view.getUint32(8, true), 0x2001);
    assert.equal(view.getUint32(12, true), address);
    assert.equal(view.getUint32(16, true), 4 * Math.ceil((44 + content.length) / 4));
    assert.equal(view.getUint32(20, true), blockNo);
    assert.equal(view.getUint32(24, true), 3);
    assert.equal(view.getUint32(28, true), FAMILY);
    assert.equal(view.getUint32(32, true), content.length);
    assert.equal(view.getUint32(36, true), type);
    assert.equal(view.getUint32(40, true), 0);
    zero(block.subarray(44, 76));
    assert.deepEqual(block.subarray(76, 76 + content.length), content);
    zero(block.subarray(76 + content.length, 508));
    assert.equal(view.getUint32(508, true), 0x0ab16f30);
  }
});

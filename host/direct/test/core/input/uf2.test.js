// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { parseUf2 } from "../../../web/core/input/uf2.js";
import { parseFirmware, parseFirmwareImage } from "../../../web/core/input/loader.js";
import { packSigned } from "../../../web/core/output/package.js";
import { DEMO_PRIVATE_KEY_PEM } from "../../../web/ui/demo-key.js";
import { FAMILY } from "../../fixtures.js";
import { uf2Fixture } from "./fixtures.js";

test("ordinary UF2 preserves payload bytes and rejects unsupported or malformed input", async () => {
  const expected = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
  assert.deepEqual(parseFirmware(uf2Fixture(), { format: "uf2" }), expected);
  assert.deepEqual(parseFirmware(uf2Fixture(undefined, 0, 8), { format: "uf2" }), expected);
  const maximumPayload = Array.from({ length: 476 }, (_, index) => index & 255);
  assert.deepEqual(parseFirmware(uf2Fixture([{ address: 0x1000, data: maximumPayload }]), { format: "uf2" }),
    new Uint8Array(maximumPayload));
  const wrapped = new Uint8Array(1030);
  wrapped.set(uf2Fixture(), 3);
  assert.deepEqual(parseFirmware(wrapped.subarray(3, 1027), { format: "uf2" }), expected);
  const top = uf2Fixture([{ address: 0xfffffffc, data: [1, 2, 3, 4] }]);
  assert.equal(parseFirmwareImage(top, { format: "uf2" }).base, 0xfffffffc);
  const mutations = [
    [0, 0, /magic/], [4, 0, /magic/], [508, 0, /magic/],
    [16, 0, /payload/], [16, 480, /payload/], [16, 3, /payload/],
    [12, 0x1001, /aligned/], [12, 0xffffffff, /aligned/],
    [24, 0, /block count/], [24, 3, /block count/], [24, 0xffffffff, /block count/],
    [20, 2, /block number/], [512 + 20, 0, /duplicate/],
    [512 + 28, 123, /inconsistent/], [512 + 8, 0, /inconsistent/],
    [28, 0x1e0424ed, /SUF2 packages/],
    ...[1, 0x1000, 0x4000, 0x8000, 0x40000000].map(flags => [8, flags, /unsupported flags/])
  ];
  for (const [offset, value, pattern] of mutations) {
    const input = uf2Fixture();
    new DataView(input.buffer).setUint32(offset, value, true);
    assert.throws(() => parseUf2(input), pattern);
  }
  const badPadding = uf2Fixture();
  badPadding[36] = 1;
  assert.throws(() => parseUf2(badPadding), /padding/);
  assert.throws(() => parseUf2(uf2Fixture().subarray(0, 1023)), /complete 512-byte/);
  const overflow = uf2Fixture([{ address: 0xfffffffc, data: [1, 2, 3, 4, 5, 6, 7, 8] }]);
  assert.throws(() => parseUf2(overflow), /overflow/);
  const overlap = uf2Fixture([
    { address: 0x1000, data: [1, 2, 3, 4, 5, 6, 7, 8] }, { address: 0x1004, data: [5, 6, 7, 8] }
  ]);
  assert.throws(() => parseFirmware(overlap, { format: "uf2" }), /overlapping/);
  const { bytes } = await packSigned({
    image: new Uint8Array([1]), base: 0x1000, productName: "TEST",
    signingKeyId: 1, familyId: FAMILY, privateKeyPem: DEMO_PRIVATE_KEY_PEM
  }, webcrypto);
  assert.throws(() => parseUf2(bytes), /invalid magic/);
});

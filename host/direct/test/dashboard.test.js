// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { readFile } from "node:fs/promises";
import {
  MAX_BYTES, detectFormat, normalizeSegments, parseAddress, parseElf, parseFill, parseFirmware,
  parseFirmwareImage, parseFirmwareSegments, parseIntelHex, parseUf2
} from "../web/core/input/index.js";
import { parseMasterKey, validateSigningKeyPem } from "../web/core/keys/index.js";
import {
  hex, packSigned, parseCreator, parseIdentifier, parseProductName, parseTimestamp
} from "../web/core/output/index.js";
import { DEMO_PRIVATE_KEY_PEM, DEMO_MASTER_KEY_PEM } from "../web/ui/demo-key.js";

const encoder = new TextEncoder();
const FAMILY = 0x12345678;
const SIGNING_ID = 7;
const MASTER_ID = 9;
const P256_ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const zero = bytes => assert.ok(bytes.every(byte => byte === 0));
const u32 = number => {
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32LE(number);
  return bytes;
};

async function createKey() {
  const pair = await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const der = new Uint8Array(await webcrypto.subtle.exportKey("pkcs8", pair.privateKey));
  const pem = `-----BEGIN PRIVATE KEY-----\n${Buffer.from(der).toString("base64")}\n-----END PRIVATE KEY-----`;
  der.fill(0);
  return { pem, publicKey: pair.publicKey };
}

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

function record(type, address = 0, data = []) {
  const bytes = [data.length, address >> 8, address & 255, type, ...data];
  bytes.push((-bytes.reduce((sum, byte) => sum + byte, 0)) & 255);
  return `:${hex(bytes)}`;
}

const eof = record(1);
const ihex = (...records) => encoder.encode(records.join("\n"));
const readHex = (input, options = {}) => parseFirmware(input, { format: "hex", base: 0x1000, ...options });

function elfFixture(elf64 = false, segments = [
  { address: 0x1000, data: [0x11, 0x22], memorySize: 6 },
  { address: 0x1002, data: [0x33] }
]) {
  const headerSize = elf64 ? 64 : 52;
  const phSize = elf64 ? 56 : 32;
  const tableEnd = headerSize + segments.length * phSize;
  const bytes = new Uint8Array(tableEnd + segments.reduce((sum, segment) => sum + (segment.data?.length ?? 0), 0));
  bytes.set([0x7f, 0x45, 0x4c, 0x46, elf64 ? 2 : 1, 1, 1]);
  const view = new DataView(bytes.buffer);
  const u16 = (offset, value) => view.setUint16(offset, value, true);
  const u32 = (offset, value) => view.setUint32(offset, value, true);
  const wide = (offset, value) => elf64 ? view.setBigUint64(offset, BigInt(value), true) : u32(offset, value);
  u16(16, 2);
  u16(18, 40);
  u32(20, 1);
  wide(24, 0x1001);
  wide(elf64 ? 32 : 28, headerSize);
  u16(elf64 ? 52 : 40, headerSize);
  u16(elf64 ? 54 : 42, phSize);
  u16(elf64 ? 56 : 44, segments.length);
  let cursor = tableEnd;
  for (let index = 0; index < segments.length; index++) {
    const segment = segments[index];
    const data = segment.data ?? [];
    const offset = headerSize + index * phSize;
    u32(offset, segment.type ?? 1);
    wide(offset + (elf64 ? 8 : 4), cursor);
    wide(offset + (elf64 ? 16 : 8), 0x9000 + index * 16);
    wide(offset + (elf64 ? 24 : 12), segment.address);
    wide(offset + (elf64 ? 32 : 16), data.length);
    wide(offset + (elf64 ? 40 : 20), segment.memorySize ?? data.length);
    bytes.set(data, cursor);
    cursor += data.length;
  }
  return bytes;
}

function uf2Fixture(segments = [
  { address: 0x1004, data: [5, 6, 7, 8] },
  { address: 0x1000, data: [1, 2, 3, 4] }
], flags = 0x2000, familyOrSize = 0xe48bff56) {
  const bytes = new Uint8Array(segments.length * 512);
  const view = new DataView(bytes.buffer);
  for (let index = 0; index < segments.length; index++) {
    const offset = index * 512;
    const segment = segments[index];
    view.setUint32(offset, 0x0a324655, true);
    view.setUint32(offset + 4, 0x9e5d5157, true);
    view.setUint32(offset + 8, flags, true);
    view.setUint32(offset + 12, segment.address, true);
    view.setUint32(offset + 16, segment.data.length, true);
    view.setUint32(offset + 20, index, true);
    view.setUint32(offset + 24, segments.length, true);
    view.setUint32(offset + 28, familyOrSize, true);
    bytes.set(segment.data, offset + 32);
    view.setUint32(offset + 508, 0x0ab16f30, true);
  }
  return bytes;
}

test("demo signing key matches the published fixture and signs the current manifest domain", async () => {
  const fixture = await readFile(new URL("../../../secret/signing-private.pem", import.meta.url), "utf8");
  assert.equal(DEMO_PRIVATE_KEY_PEM.trim(), fixture.trim());
  const masterFixture = await readFile(new URL("../../../secret/master-key.pem", import.meta.url), "utf8");
  assert.equal(DEMO_MASTER_KEY_PEM.trim(), masterFixture.trim());
  const publicPem = await readFile(new URL("../../../secret/signing-public.pem", import.meta.url), "utf8");
  const publicDer = Buffer.from(publicPem.replace(/-----[^-]+-----/g, "").replace(/\s/g, ""), "base64");
  const publicKey = await webcrypto.subtle.importKey("spki", publicDer, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const result = await packSigned({
    regions: [{ address: 0x1000, bytes: new Uint8Array([1, 2, 3]) }],
    productName: "DEMO", signingKeyId: 1, familyId: FAMILY, privateKeyPem: DEMO_PRIVATE_KEY_PEM
  }, webcrypto);
  const signatureOffset = result.manifest.length - 64;
  const message = Buffer.concat([Buffer.from("SUF2-REGION-MANIFEST\0"), result.manifest.subarray(0, signatureOffset)]);
  assert.equal(await webcrypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" },
    publicKey, result.manifest.subarray(signatureOffset), message), true);
});

test("signing-key readiness accepts usable P-256 keys and rejects malformed PEM", async () => {
  await validateSigningKeyPem(DEMO_PRIVATE_KEY_PEM, webcrypto);
  await assert.rejects(validateSigningKeyPem("not a PEM", webcrypto), /valid unencrypted PKCS#8 P-256/);
});

test("sparse addressed input is retained without filling and adjacent bytes form maximal regions", () => {
  const input = ihex(
    record(0, 0x2002, [3, 4]),
    record(0, 0x1000, [1]),
    record(0, 0x1001, [2]),
    eof
  );
  const result = parseFirmwareSegments(input, { format: "hex" });
  assert.equal(result.base, 0x1000);
  assert.equal(result.totalBytes, 4);
  assert.equal(result.regions.length, 2);
  assert.deepEqual(result.regions, [
    { address: 0x1000, bytes: new Uint8Array([1, 2]) },
    { address: 0x2002, bytes: new Uint8Array([3, 4]) }
  ]);
  assert.throws(() => parseFirmwareSegments(ihex(
    record(0, 0x1000, [1, 2]), record(0, 0x1001, [2]), eof
  ), { format: "hex" }), /overlapping/);
  assert.throws(() => parseFirmwareSegments(new Uint8Array(MAX_BYTES + 1), { format: "bin", base: 0 }), /16 MiB/);
});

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
  }, webcrypto);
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

test("input validators enforce region names, provisioned IDs and full-width timestamp bounds", async () => {
  assert.deepEqual(parseProductName("A B"), Uint8Array.from([65, 32, 66, ...new Uint8Array(9)]));
  assert.deepEqual(parseCreator("builder"), Uint8Array.from([...encoder.encode("builder"), ...new Uint8Array(9)]));
  assert.equal(parseIdentifier("0xffffffff"), 0xffffffff);
  assert.equal(parseTimestamp("18446744073709551615"), 0xffffffffffffffffn);
  for (const value of ["A".repeat(13), "é", "bad\nname"]) assert.throws(() => parseProductName(value));
  for (const value of ["x".repeat(16), "é"]) assert.throws(() => parseCreator(value));
  for (const value of ["0", "-1", "4294967296", "1.5"]) assert.throws(() => parseIdentifier(value));
  for (const value of ["-1", "18446744073709551616", "1.0"]) assert.throws(() => parseTimestamp(value));
  assert.equal(parseMasterKey(DEMO_MASTER_KEY_PEM).key.length, 32);
  assert.equal(parseMasterKey(DEMO_MASTER_KEY_PEM).testOnly, true);
  assert.throws(() => parseMasterKey(DEMO_PRIVATE_KEY_PEM));
  const legacyAes = await readFile(new URL("../../../secret/encryption-key.pem", import.meta.url), "utf8");
  assert.throws(() => parseMasterKey(legacyAes), /MASTER KEY/);
});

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

test("addressed firmware infers the lowest physical address without rebasing or using entry points", () => {
  const hexInput = ihex(
    record(4, 0, [0x08, 0]), record(0, 0x4002, [3]), record(0, 0x4000, [1, 2]),
    record(5, 0, [0x08, 0, 0x40, 1]), eof
  );
  for (const [input, format, expectedBase, expectedImage] of [
    [hexInput, "hex", 0x08004000, new Uint8Array([1, 2, 3])],
    [elfFixture(), "elf", 0x1000, new Uint8Array([0x11, 0x22, 0x33])],
    [elfFixture(true), "elf", 0x1000, new Uint8Array([0x11, 0x22, 0x33])],
    [uf2Fixture(), "uf2", 0x1000, new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8])]
  ]) {
    const { image, base } = parseFirmwareImage(input, { format });
    assert.equal(base, expectedBase);
    assert.deepEqual(image, expectedImage);
    assert.deepEqual(parseFirmware(input, { format }), expectedImage);
    assert.throws(() => parseFirmwareImage(input, { format, base: expectedBase - 1 }), /lowest/);
  }
  assert.throws(() => parseFirmwareImage(new Uint8Array([1]), { format: "bin" }), /Base/);
  assert.throws(() => parseFirmwareImage(ihex(eof), { format: "hex" }), /no file-backed/);
  for (const [input, format] of [
    [ihex(record(0, 0x1000, [1]), record(0, 0x1002, [3]), eof), "hex"],
    [elfFixture(false, [{ address: 0x1000, data: [1] }, { address: 0x1002, data: [3] }]), "elf"],
    [uf2Fixture([{ address: 0x1000, data: [1, 2, 3, 4] }, { address: 0x1008, data: [5, 6, 7, 8] }]), "uf2"]
  ]) assert.throws(() => parseFirmwareImage(input, { format }), /gaps/);
});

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

test("BIN address bounds and explicit fill behavior remain validated", () => {
  const bytes = new Uint8Array([1, 2]);
  assert.deepEqual(parseFirmware(bytes, { format: "bin", base: 0xfffffffe }), bytes);
  assert.deepEqual(parseFirmware(bytes, { format: "bin", base: 8, end: 12, fill: 255 }), new Uint8Array([1, 2, 255, 255]));
  assert.throws(() => parseFirmware(bytes, { format: "bin", base: 0xffffffff }), /segment/);
  assert.throws(() => parseFirmware(bytes, { format: "bin", base: 8, end: 9, fill: 0 }), /outside/);
  assert.throws(() => parseFirmware(new Uint8Array(), { format: "bin", base: 0 }), /1 byte/);
  assert.throws(() => parseFirmware(new Uint8Array(MAX_BYTES + 1), { format: "bin", base: 0 }), /16 MiB/);
  assert.throws(() => parseFirmware(bytes, { format: "raw", base: 0 }), /Select BIN/);
  assert.equal(parseFirmware(new Uint8Array(MAX_BYTES), { format: "bin", base: 0 }).length, MAX_BYTES);
  assert.equal(parseAddress(" 0x08000000 "), 0x08000000);
  assert.equal(parseAddress("4096"), 4096);
  assert.equal(parseAddress("0x100000000", "End", true), 0x100000000);
  for (const value of ["", "-1", "1.2", "1e3", "FF", "0x100000000", "0x1p2", "0x", "Infinity"]) {
    assert.throws(() => parseAddress(value));
  }
  assert.equal(parseFill("FF"), 255);
  assert.equal(parseFill("0x00"), 0);
  for (const value of ["F", "100", "-1", "0x", "ZZ"]) assert.throws(() => parseFill(value));
});

test("Intel HEX retains addresses, handles 64 KiB boundaries and validates records", () => {
  assert.deepEqual(readHex(ihex(record(0, 0x1000, [1, 2]), record(0, 0x1002, [3]), eof)), new Uint8Array([1, 2, 3]));
  const segment = ihex(record(2, 0, [0x01, 0x00]), record(0, 2, [7]), record(3, 0, [0, 0, 0x10, 2]), eof);
  assert.deepEqual(readHex(segment, { base: 0x1002 }), new Uint8Array([7]));
  const linear = [record(4, 0, [0x08, 0]), record(0, 0x1000, [8]), record(5, 0, [0x08, 0, 0x10, 0]), eof].join("\r\n");
  assert.deepEqual(readHex(encoder.encode(linear), { base: 0x08001000 }), new Uint8Array([8]));
  assert.deepEqual(parseIntelHex(ihex(
    record(3, 0, [0, 0, 0, 0]), record(5, 0, [0, 0, 0, 0]), eof
  )), []);
  assert.deepEqual(readHex(ihex(record(4, 0, [255, 255]), record(0, 65535, [42]), eof), { base: 0xffffffff }), new Uint8Array([42]));

  const crossing = ihex(record(4, 0, [0x08, 0]), record(0, 0xfffe, [1, 2, 3, 4]), eof);
  assert.deepEqual(parseFirmwareImage(crossing, { format: "hex" }),
    { base: 0x0800fffe, image: new Uint8Array([1, 2, 3, 4]) });
  const wrapped = ihex(record(2, 0, [0x01, 0]), record(0, 0xffff, [1, 2]), eof);
  assert.deepEqual(parseIntelHex(wrapped), [
    { address: 0x10fff, bytes: new Uint8Array([1]) },
    { address: 0x1000, bytes: new Uint8Array([2]) }
  ]);
  const mixed = parseIntelHex(ihex(
    record(2, 0, [0x01, 0]), record(0, 0xffff, [1, 2]),
    record(4, 0, [0x08, 0]), record(0, 0xffff, [3, 4]), record(0, 0, [5]),
    record(2, 0, [0x02, 0]), record(0, 0xffff, [6, 7]), eof
  ));
  assert.deepEqual(mixed.map(segment => segment.address),
    [0x10fff, 0x1000, 0x0800ffff, 0x08000000, 0x11fff, 0x2000]);
  assert.deepEqual(mixed.flatMap(segment => [...segment.bytes]), [1, 2, 3, 4, 5, 6, 7]);
  const filled = parseFirmwareSegments(wrapped, { format: "hex", fillGaps: true, fill: 0xee });
  assert.equal(filled.regions.length, 1);
  assert.equal(filled.regions[0].bytes.length, 65536);
  assert.equal(filled.regions[0].bytes[0], 2);
  assert.equal(filled.regions[0].bytes[65535], 1);
  assert.equal(filled.regions[0].bytes[1], 0xee);

  const data = record(0, 0x1000, [1, 2]);
  const invalid = [
    [encoder.encode(`${data.slice(0, -2)}00\n${eof}`), /checksum/],
    [encoder.encode(":0100000001FE0\n" + eof), /malformed/],
    [encoder.encode(":0200000001FD\n" + eof), /length/],
    [ihex(data), /EOF/],
    [ihex(eof, data), /after EOF/],
    [ihex(record(1, 1)), /EOF must/],
    [ihex(record(1, 0, [0])), /EOF must/],
    [ihex(data, eof, eof), /after EOF/],
    [ihex(record(6), eof), /unsupported record type/],
    [ihex(record(2, 1, [0, 0]), eof), /extended address/],
    [ihex(record(4, 0, [0]), eof), /extended address/],
    [ihex(record(3, 0, [0]), eof), /start address/],
    [ihex(record(5, 1, [0, 0, 0, 0]), eof), /start address/],
    [ihex(record(3, 0, [0, 0, 0, 0]), record(3, 0, [0, 0, 0, 0]), eof), /duplicate start/],
    [ihex(record(5, 0, [0, 0, 0, 0]), record(5, 0, [0, 0, 0, 0]), eof), /duplicate start/],
    [ihex(record(4, 0, [255, 255]), record(0, 65535, [1, 2]), eof), /overflow/],
    [ihex(data, record(0, 0x1001, [2]), eof), /overlapping/],
    [ihex(data, data, eof), /overlapping/],
    [encoder.encode(`:${"00".repeat(261)}\n${eof}`), /malformed/],
    [encoder.encode("é"), /ASCII/]
  ];
  for (const [input, pattern] of invalid) assert.throws(() => readHex(input), pattern);
});

test("Intel HEX coalesces adjacent records and bounds separate data ranges", () => {
  const count = 16_385;
  const contiguous = encoder.encode([
    ...Array.from({ length: count }, (_, address) => record(0, address, [address & 255])),
    eof
  ].join("\n"));
  const merged = parseIntelHex(contiguous);
  assert.equal(merged.length, 1);
  assert.equal(merged[0].bytes.length, count);

  const fragmented = encoder.encode([
    ...Array.from({ length: count }, (_, index) => record(0, index * 2, [index & 255])),
    eof
  ].join("\n"));
  assert.throws(() => parseIntelHex(fragmented), /16384 separate data ranges/);
});

test("HEX explicit gap filling keeps exact range and size validation", () => {
  const input = ihex(record(0, 0x1003, [3]), record(0, 0x1000, [1]), eof);
  assert.throws(() => readHex(input), /gaps/);
  assert.throws(() => readHex(input, { end: 0x1004 }), /together/);
  assert.throws(() => readHex(input, { fill: 255 }), /together/);
  assert.throws(() => readHex(input, { base: 0xfff, end: 0x1004, fill: 0 }), /lowest/);
  assert.throws(() => readHex(input, { end: 0x1003, fill: 0 }), /outside/);
  assert.deepEqual(readHex(input, { end: 0x1006, fill: 255 }), new Uint8Array([1, 255, 255, 3, 255, 255]));
  assert.throws(() => readHex(input, { end: 0x1000 + MAX_BYTES + 1, fill: 0 }), /16 MiB/);
  assert.throws(() => readHex(input, { end: 0x1003, fill: 256 }), /one byte/);
  const options = { format: "hex", fillGaps: true, fill: 255 };
  const filled = parseFirmwareSegments(input, options);
  assert.equal(filled.filledGaps, true);
  assert.deepEqual(filled.regions, [{ address: 0x1000, bytes: new Uint8Array([1, 255, 255, 3]) }]);
  assert.throws(() => parseFirmwareSegments(elfFixture(), { format: "elf", fillGaps: true, fill: 0 }), /Gap filling/);
});

for (const elf64 of [false, true]) {
  const name = elf64 ? "ELF64" : "ELF32";
  test(`${name} uses physical PT_LOAD bytes, excludes BSS and rejects malformed input`, () => {
    const input = elfFixture(elf64, [
      { address: 0x1000, data: [1, 2], memorySize: 99 },
      { address: 0x1002, data: [3] },
      { address: 0x1003, data: [], memorySize: 4096 },
      { address: 0x5000, data: [9], type: 4 }
    ]);
    assert.deepEqual(parseFirmware(input, { format: "elf", base: 0x1000 }), new Uint8Array([1, 2, 3]));
    assert.equal(parseElf(input).length, 2);
    const unused = elfFixture(elf64, [
      { address: 0x1000, data: [1, 2, 3] },
      { address: 0x2000, data: [9], type: 0 }
    ]);
    const unusedView = new DataView(unused.buffer, unused.byteOffset, unused.byteLength);
    if (elf64) unusedView.setBigUint64(64 + 56 + 8, 0xffffffffffffffffn, true);
    else unusedView.setUint32(52 + 32 + 4, 0xffffffff, true);
    assert.deepEqual(parseFirmware(unused, { format: "elf", base: 0x1000 }), new Uint8Array([1, 2, 3]));
    assert.throws(() => parseFirmware(input, { format: "elf", base: 0x9000 }), /lowest/);
    assert.throws(() => parseFirmware(input, { format: "elf", base: 0x1000, end: 0x1002, fill: 0 }), /outside/);
    const sparse = elfFixture(elf64, [{ address: 0x1000, data: [1] }, { address: 0x1003, data: [4] }]);
    assert.throws(() => parseFirmware(sparse, { format: "elf", base: 0x1000 }), /gaps/);
    assert.deepEqual(parseFirmware(sparse, { format: "elf", base: 0x1000, end: 0x1005, fill: 0 }),
      new Uint8Array([1, 0, 0, 4, 0]));
    const malformed = input.slice();
    malformed[0] = 0;
    assert.throws(() => parseElf(malformed), /magic/);
    assert.throws(() => parseElf(input.subarray(0, 15)), /magic/);
    const headerSize = elf64 ? 64 : 52;
    assert.throws(() => parseElf(input.subarray(0, headerSize - 1)), /header is truncated/);
    const mutations = [
      [view => view.setUint8(4, 3), /ELF32/],
      [view => view.setUint8(5, 2), /little-endian/],
      [view => view.setUint8(6, 2), /identification version/],
      [view => view.setUint16(16, 3, true), /ET_EXEC/],
      [view => view.setUint32(20, 2, true), /ELF version/],
      [view => view.setUint16(elf64 ? 52 : 40, 1, true), /header size/],
      [view => view.setUint16(elf64 ? 54 : 42, 1, true), /program header size/],
      [view => view.setUint16(elf64 ? 56 : 44, 0xffff, true), /ordinary/],
      [view => view.setUint16(elf64 ? 56 : 44, 500, true), /table is out of bounds/],
      [view => view.setUint32(elf64 ? 32 : 28, 0, true), /table is out of bounds/],
      [view => view.setUint32(headerSize + (elf64 ? 8 : 4), 0xffff, true), /file bytes/],
      [view => view.setUint32(headerSize + (elf64 ? 40 : 20), 1, true), /filesz exceeds memsz/],
      [view => view.setUint32(headerSize + (elf64 ? 24 : 12), 0xffffffff, true), /physical address/]
    ];
    for (const [mutate, pattern] of mutations) {
      const candidate = elfFixture(elf64);
      mutate(new DataView(candidate.buffer));
      assert.throws(() => parseElf(candidate), pattern);
    }
    if (elf64) {
      const wideAddress = elfFixture(true);
      new DataView(wideAddress.buffer).setBigUint64(headerSize + 24, 0x100000000n, true);
      assert.throws(() => parseElf(wideAddress), /physical address/);
      const wideOffset = elfFixture(true);
      new DataView(wideOffset.buffer).setBigUint64(32, 1n << 63n, true);
      assert.throws(() => parseElf(wideOffset), /table is out of bounds/);
    }
    const overlap = elfFixture(elf64, [{ address: 0x1000, data: [1, 2] }, { address: 0x1001, data: [2] }]);
    assert.throws(() => parseFirmware(overlap, { format: "elf", base: 0x1000 }), /overlapping/);
    assert.throws(() => parseFirmware(elfFixture(elf64, [{ address: 0x1000, data: [] }]), { format: "elf" }), /no file-backed/);
  });
}

test("segment normalization rejects invalid data before output allocation", () => {
  const bytes = new Uint8Array([1]);
  assert.throws(() => normalizeSegments([{ address: 0, bytes }], { base: undefined }), /Base/);
  assert.throws(() => normalizeSegments([{ address: NaN, bytes }], { base: 0 }), /segment/);
  assert.throws(() => normalizeSegments([{ address: 0, bytes: [] }], { base: 0 }), /segment/);
  assert.throws(() => parseIntelHex(new Uint8Array(MAX_BYTES + 1)), /16 MiB/);
});

test("dashboard presents package details before firmware", async () => {
  const markup = await readFile(new URL("../web/index.html", import.meta.url), "utf8");
  const details = markup.indexOf('id="product-name"');
  const firmware = markup.indexOf('id="firmware"');
  assert.ok(details >= 0 && firmware > details);
  assert.match(markup, /id="product-name" type="text" value="suf2 demo"/);
  assert.match(markup, /id="family-id" type="text" value="0x12345678"/);
  assert.match(markup, /id="creator" type="text" value="demo user"/);
  assert.doesNotMatch(markup, /<small>Package Builder<\/small>/);
  assert.match(markup, /<small class="app-version">App v0\.0\.0-debug<\/small>/);
  assert.match(markup, /<option value="demo">Public demo key<\/option>/);
  assert.match(markup, /<fieldset class="firmware-section">/);
  assert.doesNotMatch(markup, /id="timestamp"/);
  assert.ok(markup.indexOf('id="signing-key-id"') < markup.indexOf('id="key-mode"'));
  assert.ok(markup.indexOf('id="master-key-id"') < markup.indexOf('id="master-key-mode"'));
  assert.equal((markup.match(/class="key-controls"/g) ?? []).length, 2);
  assert.match(markup, /<dialog id="key-entry"/);
  assert.match(markup, /id="cancel-key-entry"/);
  assert.match(markup, /id="confirm-key-entry"/);
  assert.match(markup, /id="open-signing-key"/);
  assert.match(markup, /id="open-master-key"/);
  assert.doesNotMatch(markup, /id="custom-key"|id="custom-master-key"/);
  assert.match(markup, /id="pack" type="submit" disabled/);
  assert.equal((markup.match(/role="status"/g) ?? []).length, 1);
  assert.ok(markup.indexOf('id="status"') < markup.indexOf('class="actions"'));
  assert.match(markup, /id="signing-key-source-file" type="radio" name="signing-key-source" value="file" checked/);
  assert.match(markup, /id="signing-key-source-paste" type="radio" name="signing-key-source" value="paste"/);
  assert.match(markup, /id="master-key-source-file" type="radio" name="master-key-source" value="file" checked/);
  assert.match(markup, /id="security-version"[^>]*aria-describedby="security-version-error"/);
  assert.match(markup, /id="security-version-error" class="field-error" hidden/);
});

test("dashboard puts persistent field guidance in accessible help popovers", async () => {
  const markup = await readFile(new URL("../web/index.html", import.meta.url), "utf8");
  const styles = await readFile(new URL("../web/ui/styles.css", import.meta.url), "utf8");
  const popovers = [...markup.matchAll(/<details class="field-help[^"]*">([\s\S]*?)<\/details>/g)];
  assert.ok(popovers.length >= 14);
  for (const [, popover] of popovers) {
    assert.match(popover, /<summary aria-label="[^"]+"/);
    assert.match(popover, /class="field-help-popover"/);
  }
  assert.doesNotMatch(markup, /<p class="help">/);
  assert.match(styles, /\.field-help:hover .*\.field-help:focus-within .*\.field-help\[open\]/);
  assert.match(styles, /@media \(min-width: 1200px\)[\s\S]*main \{ max-width: 1240px; \}[\s\S]*repeat\(3, minmax\(0, 1fr\)\)/);
  assert.match(styles, /@media \(min-width: 601px\) and \(max-width: 1199px\)[\s\S]*left: auto; right: 0;/);
});

test("dashboard submits sparse input as regions and clears key fields after building", async t => {
  const controls = new Map();
  const pageEvents = new Map();
  let lastBlob;
  let focusedId;
  const initiallyHidden = new Set([
    "base-input", "signing-key-fields", "master-key-fields", "encryption-options",
    "error", "gap-fill-options", "hex-gap-controls", "key-entry-error",
    "open-signing-key", "open-master-key", "view-package",
    "signing-key-pem-field", "master-key-pem-field",
    "product-name-error", "family-id-error", "security-version-error", "creator-error",
    "firmware-error", "gap-fill-error", "base-error", "signing-key-id-error",
    "master-key-id-error"
  ]);
  const element = id => {
    if (!controls.has(id)) controls.set(id, {
      files: [], checked: false,
      hidden: initiallyHidden.has(id),
      open: false,
      disabled: false, textContent: "", events: new Map(),
      get value() { return this.inputValue ?? ""; },
      set value(value) { this.inputValue = value; if (!value) this.files = []; },
      addEventListener(name, listener) { this.events.set(name, listener); },
      dispatchEvent(event) { this.events.get(event.type)?.(event); return true; },
      showModal() { this.open = true; },
      close() { this.open = false; this.events.get("close")?.(); },
      focus() { focusedId = id; },
      setAttribute(name, value) { this[name] = value; },
      getAttribute(name) { return this[name]; },
      removeAttribute(name) { delete this[name]; }
    });
    return controls.get(id);
  };
  const form = element("pack-form");
  form.reset = () => {
    for (const control of controls.values()) {
      control.value = "";
      control.checked = false;
    }
    element("signing-key-source-file").checked = true;
    element("master-key-source-file").checked = true;
    element("key-mode").value = "demo";
    element("encryption-mode").value = "none";
    element("product-name").value = "suf2 demo";
    element("family-id").value = "0x12345678";
    element("creator").value = "demo user";
    element("master-key-id").value = "1";
    element("master-key-mode").value = "demo";
    element("signing-key-id").value = "1";
    element("security-version").value = "0";
    element("gap-fill").value = "0xFF";
  };
  t.after(() => pageEvents.get("pagehide")?.());
  const names = ["document", "window", "crypto", "URL"];
  for (const name of names) {
    const original = Object.getOwnPropertyDescriptor(globalThis, name);
    t.after(() => original ? Object.defineProperty(globalThis, name, original) : delete globalThis[name]);
  }
  Object.defineProperty(globalThis, "document", { configurable: true, value: { getElementById: element } });
  Object.defineProperty(globalThis, "window", {
    configurable: true, value: { addEventListener: (name, listener) => pageEvents.set(name, listener) }
  });
  Object.defineProperty(globalThis, "crypto", { configurable: true, value: webcrypto });
  Object.defineProperty(globalThis, "URL", {
    configurable: true, value: { createObjectURL: blob => { lastBlob = blob; return "blob:test"; }, revokeObjectURL() {} }
  });
  await import("../web/ui/app.js?dom-test");
  element("signing-key-source-file").checked = true;
  element("master-key-source-file").checked = true;
  Object.defineProperty(form, "elements", { get: () => [...controls.values()] });
  assert.equal(element("pack").disabled, true);
  assert.equal(element("encryption-options").hidden, true);
  assert.equal(element("signing-key-fields").hidden, true);
  assert.equal(element("master-key-fields").hidden, true);
  const sparse = ihex(record(0, 0x1000, [1]), record(0, 0x2000, [2]), eof);
  element("firmware").files = [{
    name: "sparse.hex", size: sparse.length, arrayBuffer: async () => sparse.buffer
  }];
  element("product-name").value = "TEST";
  element("family-id").value = "0x12345678";
  element("signing-key-id").value = "1";
  element("security-version").value = "0";
  element("creator").value = "demo user";
  element("master-key-id").value = "1";
  element("key-mode").value = "demo";
  element("encryption-mode").value = "none";
  element("master-key-mode").value = "demo";
  await element("firmware").events.get("change")();
  assert.equal(element("base-info").textContent,
    "HEX · 2 bytes across 2 address ranges: 0x00001000 to 0x00001000, 0x00002000 to 0x00002000.");
  assert.equal(element("pack").disabled, false);
  element("security-version").value = "invalid";
  await form.events.get("input")({ target: element("security-version") });
  assert.equal(element("pack").disabled, true);
  assert.match(element("status").textContent, /Security version/);
  assert.equal(element("security-version").getAttribute?.("aria-invalid"), "true");
  assert.equal(element("security-version-error").hidden, false);
  assert.match(element("security-version-error").textContent, /Security version/);
  element("security-version").value = "0";
  await form.events.get("input")({ target: element("security-version") });
  assert.equal(element("pack").disabled, false);
  assert.equal(element("security-version").getAttribute?.("aria-invalid"), undefined);
  assert.equal(element("security-version-error").hidden, true);
  element("fill-gaps").checked = true;
  await element("fill-gaps").events.get("change")();
  assert.match(element("base-info").textContent, /Filled gaps with 0xFF/);
  element("fill-gaps").checked = false;
  await element("fill-gaps").events.get("change")();
  assert.doesNotMatch(element("base-info").textContent, /Filled gaps/);
  const submit = form.events.get("submit");
  const timestampBefore = BigInt(Math.floor(Date.now() / 1000));
  await submit({ preventDefault() {} });
  const timestampAfter = BigInt(Math.floor(Date.now() / 1000));
  const packageBytes = new Uint8Array(await lastBlob.arrayBuffer());
  const timestamp = new DataView(packageBytes.buffer).getBigUint64(76 + 24, true);
  assert.ok(timestamp >= timestampBefore && timestamp <= timestampAfter);
  assert.equal(element("error").hidden, true);
  assert.equal(element("result").open, true);
  assert.equal(element("region-count").textContent, "2");
  assert.equal(element("image-size").textContent, "2 bytes");
  assert.match(element("result-help").textContent, /public demo key; development use only/);
  assert.equal(element("transport-profile").textContent, "SUF2 specification transport");
  assert.match(element("base-info").textContent, /0x00001000.*0x00002000/);
  element("close-result").events.get("click")();
  assert.equal(element("result").open, false);
  assert.equal(element("view-package").hidden, false);
  assert.match(element("status").textContent, /Use View package/);
  element("view-package").events.get("click")();
  assert.equal(element("result").open, true);
  assert.equal(element("status").textContent, "");
  const custom = await createKey();
  element("key-mode").value = "custom";
  element("key-mode").events.get("change")();
  assert.equal(element("key-entry").open, true);
  assert.equal(element("signing-key-fields").hidden, false);
  assert.equal(element("signing-key-file-field").hidden, false);
  assert.equal(element("signing-key-pem-field").hidden, true);
  assert.equal(element("pack").disabled, true);
  element("signing-key-source-file").checked = false;
  element("signing-key-source-paste").checked = true;
  await element("signing-key-source-paste").events.get("change")();
  assert.equal(element("signing-key-file-field").hidden, true);
  assert.equal(element("signing-key-pem-field").hidden, false);
  element("key-pem").value = "not a PEM";
  await element("key-pem").events.get("input")();
  assert.equal(element("pack").disabled, true);
  await element("confirm-key-entry").events.get("click")();
  assert.equal(element("key-entry-error").hidden, false);
  assert.match(element("key-entry-error").textContent, /valid unencrypted PKCS#8 P-256/);
  assert.equal(element("key-pem").getAttribute?.("aria-invalid"), "true");
  assert.equal(element("key-pem").getAttribute?.("aria-describedby"), "key-entry-error");
  element("signing-key-source-paste").checked = false;
  element("signing-key-source-file").checked = true;
  await element("signing-key-source-file").events.get("change")();
  assert.equal(element("key-pem").value, "");
  assert.equal(element("key-entry-error").hidden, true);
  assert.equal(element("key-pem").getAttribute?.("aria-invalid"), undefined);
  element("signing-key-source-file").checked = false;
  element("signing-key-source-paste").checked = true;
  await element("signing-key-source-paste").events.get("change")();
  element("cancel-key-entry").events.get("click")();
  assert.equal(element("key-entry").open, false);
  assert.equal(element("key-mode").value, "demo");
  assert.equal(element("key-pem").value, "");

  element("key-mode").value = "custom";
  element("key-mode").events.get("change")();
  element("key-pem").value = custom.pem;
  await element("key-pem").events.get("input")();
  await element("confirm-key-entry").events.get("click")();
  assert.equal(element("key-entry").open, false);
  assert.equal(element("pack").disabled, false);
  await submit({ preventDefault() {} });
  assert.equal(element("result").open, true);
  assert.equal(focusedId, "download");
  assert.equal(element("key-pem").value, "");
  assert.equal(element("pack").disabled, true);
  assert.equal(element("status").textContent, "");
  assert.equal(element("open-signing-key").hidden, false);
  assert.equal(element("open-signing-key").textContent, "Enter signing key");
  element("close-result").events.get("click")();
  assert.match(element("status").textContent, /Package ready.*Validate your custom signing key/);
  element("open-signing-key").events.get("click")();
  assert.equal(element("key-entry").open, true);
  assert.equal(focusedId, "key-pem");
  assert.equal(element("key-mode").value, "custom");
  let defaultPrevented = false;
  element("key-entry").events.get("cancel")({ preventDefault() { defaultPrevented = true; } });
  assert.equal(defaultPrevented, true);
  assert.equal(element("key-entry").open, false);
  assert.equal(element("key-mode").value, "custom");
  element("open-signing-key").events.get("click")();
  assert.equal(element("key-entry").open, true);
  element("key-pem").value = custom.pem;
  await element("key-pem").events.get("input")();
  await element("confirm-key-entry").events.get("click")();
  assert.equal(element("pack").disabled, false);
  assert.equal(element("open-signing-key").textContent, "Change signing key");
  element("key-mode").value = "demo";
  element("key-mode").events.get("change")();
  assert.equal(element("open-signing-key").hidden, true);
  element("encryption-mode").value = "all";
  element("encryption-mode").events.get("change")();
  assert.equal(element("encryption-options").hidden, false);
  element("master-key-id").value = "0";
  await form.events.get("input")({ target: element("master-key-id") });
  assert.equal(element("pack").disabled, true);
  element("master-key-id").value = "1";
  await form.events.get("input")({ target: element("master-key-id") });
  assert.equal(element("pack").disabled, false);
  element("master-key-mode").value = "custom";
  element("master-key-mode").events.get("change")();
  assert.equal(element("key-entry").open, true);
  assert.equal(focusedId, "master-key-file");
  assert.equal(element("master-key-fields").hidden, false);
  element("master-key-source-file").checked = false;
  element("master-key-source-paste").checked = true;
  await element("master-key-source-paste").events.get("change")();
  assert.equal(element("master-key-file-field").hidden, true);
  assert.equal(element("master-key-pem-field").hidden, false);
  assert.equal(element("pack").disabled, true);
  element("master-key-pem").value = DEMO_MASTER_KEY_PEM;
  await element("master-key-pem").events.get("input")();
  await element("confirm-key-entry").events.get("click")();
  assert.equal(element("key-entry").open, false);
  assert.equal(element("pack").disabled, false);
  assert.equal(element("open-master-key").hidden, false);
  element("master-key-mode").value = "demo";
  element("master-key-mode").events.get("change")();
  assert.equal(element("pack").disabled, false);
  await submit({ preventDefault() {} });
  assert.equal(element("result").open, true, element("error").textContent);
  assert.equal(element("encryption-id").textContent, "1");
  assert.equal(element("encrypted-blocks").textContent, "3");
  assert.match(element("result-help").textContent, /public and does not protect firmware/);
});

test("detectFormat maps firmware file extensions and rejects others", () => {
  assert.equal(detectFormat("app.BIN"), "bin");
  assert.equal(detectFormat("app.ihex"), "hex");
  assert.equal(detectFormat("app.axf"), "elf");
  assert.equal(detectFormat("app.uf2"), "uf2");
  assert.throws(() => detectFormat("app.txt"), /\.bin, \.hex/);
});

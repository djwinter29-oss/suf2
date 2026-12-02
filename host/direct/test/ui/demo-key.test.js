// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { readFile } from "node:fs/promises";
import { packSigned } from "../../web/core/output/package.js";
import { DEMO_PRIVATE_KEY_PEM, DEMO_MASTER_KEY_PEM } from "../../web/ui/demo-key.js";
import { FAMILY } from "../fixtures.js";

test("demo signing key matches the published fixture and signs the current manifest domain", async () => {
  const fixture = await readFile(new URL("../../../../secret/signing-private.pem", import.meta.url), "utf8");
  assert.equal(DEMO_PRIVATE_KEY_PEM.trim(), fixture.trim());
  const masterFixture = await readFile(new URL("../../../../secret/master-key.pem", import.meta.url), "utf8");
  assert.equal(DEMO_MASTER_KEY_PEM.trim(), masterFixture.trim());
  const publicPem = await readFile(new URL("../../../../secret/signing-public.pem", import.meta.url), "utf8");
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

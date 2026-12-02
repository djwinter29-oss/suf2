// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { validateSigningKeyPem } from "../../../web/core/keys/signing-key.js";
import { DEMO_PRIVATE_KEY_PEM } from "../../../web/ui/demo-key.js";

test("signing-key readiness accepts usable P-256 keys and rejects malformed PEM", async () => {
  await validateSigningKeyPem(DEMO_PRIVATE_KEY_PEM, webcrypto);
  await assert.rejects(validateSigningKeyPem("not a PEM", webcrypto), /valid unencrypted PKCS#8 P-256/);
});

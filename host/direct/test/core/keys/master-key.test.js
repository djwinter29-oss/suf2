// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import test from "node:test";
import assert from "node:assert/strict";
import { parseMasterKey } from "../../../web/core/keys/master-key.js";
import { DEMO_PRIVATE_KEY_PEM, DEMO_MASTER_KEY_PEM } from "../../../web/ui/demo-key.js";

test("master-key parsing retains test-key status and rejects other key containers", () => {
  const bundle = parseMasterKey(DEMO_MASTER_KEY_PEM);
  assert.equal(bundle.key.length, 32);
  assert.equal(bundle.testOnly, true);
  bundle.key.fill(0);
  assert.throws(() => parseMasterKey(DEMO_PRIVATE_KEY_PEM), /MASTER KEY/);
});

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import test from "node:test";
import assert from "node:assert/strict";
import { MAX_BYTES } from "../../../web/core/format/limits.js";
import { normalizeSegments } from "../../../web/core/input/regions.js";
import { parseIntelHex } from "../../../web/core/input/intel-hex.js";

test("segment normalization rejects invalid data before output allocation", () => {
  const bytes = new Uint8Array([1]);
  assert.throws(() => normalizeSegments([{ address: 0, bytes }], { base: undefined }), /Base/);
  assert.throws(() => normalizeSegments([{ address: NaN, bytes }], { base: 0 }), /segment/);
  assert.throws(() => normalizeSegments([{ address: 0, bytes: [] }], { base: 0 }), /segment/);
  assert.throws(() => parseIntelHex(new Uint8Array(MAX_BYTES + 1)), /16 MiB/);
});

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import test from "node:test";
import assert from "node:assert/strict";
import { parseCreator, parseIdentifier, parseProductName, parseTimestamp } from "../../../web/core/output/metadata.js";
import { encoder } from "../../fixtures.js";

test("metadata validators enforce names, IDs and full-width timestamp bounds", () => {
  assert.deepEqual(parseProductName("A B"), Uint8Array.from([65, 32, 66, ...new Uint8Array(9)]));
  assert.deepEqual(parseCreator("builder"), Uint8Array.from([...encoder.encode("builder"), ...new Uint8Array(9)]));
  assert.equal(parseIdentifier("0xffffffff"), 0xffffffff);
  assert.equal(parseTimestamp("18446744073709551615"), 0xffffffffffffffffn);
  for (const value of ["A".repeat(13), "é", "bad\nname"]) assert.throws(() => parseProductName(value));
  for (const value of ["x".repeat(16), "é"]) assert.throws(() => parseCreator(value));
  for (const value of ["0", "-1", "4294967296", "1.5"]) assert.throws(() => parseIdentifier(value));
  for (const value of ["-1", "18446744073709551616", "1.0"]) assert.throws(() => parseTimestamp(value));
});

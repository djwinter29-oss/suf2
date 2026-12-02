// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import test from "node:test";
import assert from "node:assert/strict";
import { parseAddress, parseFill } from "../../../web/core/input/address.js";

test("address and fill parsers enforce explicit integer syntax and range bounds", () => {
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

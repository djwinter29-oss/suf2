// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import test from "node:test";
import assert from "node:assert/strict";
import { detectFormat } from "../../../web/core/input/detect.js";

test("detectFormat maps firmware file extensions and rejects others", () => {
  assert.equal(detectFormat("app.BIN"), "bin");
  assert.equal(detectFormat("app.ihex"), "hex");
  assert.equal(detectFormat("app.axf"), "elf");
  assert.equal(detectFormat("app.uf2"), "uf2");
  assert.throws(() => detectFormat("app.txt"), /\.bin, \.hex/);
});

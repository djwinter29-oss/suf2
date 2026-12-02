// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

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

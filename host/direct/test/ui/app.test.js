// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { MAX_BYTES } from "../../web/core/format/limits.js";
import { DEMO_MASTER_KEY_PEM } from "../../web/ui/demo-key.js";
import { createKey, record, eof, ihex } from "../fixtures.js";

let dashboardInstance = 0;

async function createDashboard(t, crypto = webcrypto) {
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
  Object.defineProperty(globalThis, "crypto", { configurable: true, value: crypto });
  Object.defineProperty(globalThis, "URL", {
    configurable: true, value: { createObjectURL: blob => { lastBlob = blob; return "blob:test"; }, revokeObjectURL() {} }
  });
  await import(`../../web/ui/dashboard-app.js?dom-test=${dashboardInstance++}`);
  element("signing-key-source-file").checked = true;
  element("master-key-source-file").checked = true;
  Object.defineProperty(form, "elements", { get: () => [...controls.values()] });
  form.reset();
  return {
    element, form, pageEvents,
    get lastBlob() { return lastBlob; },
    get focusedId() { return focusedId; }
  };
}

async function selectSparseFirmware({ element }) {
  const bytes = ihex(record(0, 0x1000, [1]), record(0, 0x2000, [2]), eof);
  element("firmware").files = [{
    name: "sparse.hex", size: bytes.length, arrayBuffer: async () => bytes.buffer
  }];
  await element("firmware").events.get("change")();
}

test("dashboard ignores stale firmware completions after replacement or reset", async t => {
  for (const action of ["replace", "reset"]) {
    for (const failure of ["read", "parse"]) {
      await t.test(`${action} before stale ${failure} failure`, async t => {
        const { element } = await createDashboard(t);
        let settle;
        const read = new Promise((resolve, reject) => {
          settle = failure === "read" ? () => reject(new Error("Old file read failed"))
            : () => resolve(new Uint8Array([0]).buffer);
        });
        element("firmware").files = [{ name: "old.hex", size: 1, arrayBuffer: () => read }];
        const pending = element("firmware").events.get("change")();
        if (action === "replace") {
          const bytes = ihex(record(0, 0x1000, [1]), eof);
          element("firmware").files = [{
            name: "good.hex", size: bytes.length, arrayBuffer: async () => bytes.buffer
          }];
          await element("firmware").events.get("change")();
          assert.equal(element("pack").disabled, false);
        } else {
          await element("clear").events.get("click")();
          assert.equal(element("pack").disabled, true);
        }
        const state = () => ({
          invalid: element("firmware").getAttribute("aria-invalid"),
          fieldError: element("firmware-error").textContent,
          fieldErrorHidden: element("firmware-error").hidden,
          error: element("error").textContent,
          errorHidden: element("error").hidden,
          summary: element("base-info").textContent,
          status: element("status").textContent,
          disabled: element("pack").disabled
        });
        const expected = state();
        settle();
        await pending;
        assert.deepEqual(state(), expected);
      });
    }
  }
});

test("dashboard ignores edited preview options until their own validation completes", async t => {
  for (const field of ["base", "gap-fill", "fill-gaps"]) {
    for (const failure of [false, true]) {
      await t.test(`${field} changed before read ${failure ? "failure" : "success"}`, async t => {
        const { element, form } = await createDashboard(t);
        const bytes = field === "base" ? new Uint8Array([1])
          : ihex(record(0, 0x1000, [1]), record(0, 0x1002, [2]), eof);
        let settle;
        const pending = new Promise((resolve, reject) => {
          settle = () => failure ? reject(new Error("Old read failed")) : resolve(bytes.buffer);
        });
        let reads = 0;
        element("firmware").files = [{
          name: field === "base" ? "image.bin" : "image.hex", size: bytes.length,
          arrayBuffer: () => ++reads === 1 ? pending : Promise.resolve(bytes.buffer)
        }];
        element("base").value = "0x1000";
        element("fill-gaps").checked = field === "gap-fill";
        const preview = element(field).events.get("change")();
        if (field === "fill-gaps") element(field).checked = true;
        else element(field).value = field === "base" ? "0x2000" : "0x00";
        form.events.get("input")();
        const state = () => ({
          summary: element("base-info").textContent,
          status: element("status").textContent,
          error: element("error").textContent,
          invalid: element("firmware").getAttribute("aria-invalid"),
          disabled: element("pack").disabled
        });
        const expected = state();
        settle();
        await preview;
        assert.deepEqual(state(), expected);
        assert.equal(element("pack").disabled, true);
        await element(field).events.get("change")();
        assert.equal(element("pack").disabled, false);
        assert.match(element("base-info").textContent, field === "base" ? /0x00002000/
          : field === "gap-fill" ? /Filled gaps with 0x00/ : /Filled gaps with 0xFF/);
      });
    }
  }
});

test("dashboard prevents overlapping builds and preserves busy state during readiness events", async t => {
  let releaseSigning;
  let signingStarted;
  const signing = new Promise(resolve => { signingStarted = resolve; });
  const signingGate = new Promise(resolve => { releaseSigning = resolve; });
  const crypto = {
    subtle: new Proxy(webcrypto.subtle, {
      get(target, name) {
        if (name === "sign") return async (...args) => {
          signingStarted();
          await signingGate;
          return target.sign(...args);
        };
        const value = Reflect.get(target, name, target);
        return typeof value === "function" ? value.bind(target) : value;
      }
    })
  };
  const { element, form } = await createDashboard(t, crypto);
  const bytes = new Uint8Array([1]);
  let reads = 0;
  element("base").value = "0x1000";
  element("firmware").files = [{
    name: "image.bin", size: bytes.length,
    arrayBuffer: () => {
      reads++;
      return Promise.resolve(bytes.buffer);
    }
  }];
  await element("firmware").events.get("change")();
  const submit = () => form.events.get("submit")({ preventDefault() {} });
  const first = submit();
  await signing;
  const second = submit();
  form.events.get("input")();
  form.events.get("change")();
  const busy = { reads, disabled: element("pack").disabled, status: element("status").textContent };
  releaseSigning();
  await Promise.all([first, second]);
  assert.deepEqual(busy, { reads: 1, disabled: true, status: "Building your package in this browser…" });
  assert.equal(element("result").open, true);
  assert.equal(element("clear").disabled, false);
});

test("dashboard discards obsolete builds without disturbing newer work after page restoration", async t => {
  for (const stage of ["file read", "signing"]) {
    for (const failure of [false, true]) {
      await t.test(`${stage} ${failure ? "failure" : "success"} after pagehide`, async t => {
        let settle;
        const pending = new Promise((resolve, reject) => {
          settle = () => failure ? reject(new Error("Old build failed")) : resolve();
        });
        let settleNewSigning;
        const newSigningPending = new Promise(resolve => { settleNewSigning = resolve; });
        let entered;
        const signing = new Promise(resolve => { entered = resolve; });
        let enteredNewSigning;
        const newSigning = new Promise(resolve => { enteredNewSigning = resolve; });
        let signCalls = 0;
        const crypto = {
          subtle: new Proxy(webcrypto.subtle, {
            get(target, name) {
              if (name === "sign" && stage === "signing") {
                const call = ++signCalls;
                return async (...args) => {
                  if (call === 1) {
                    entered();
                    await pending;
                  } else {
                    enteredNewSigning();
                    await newSigningPending;
                  }
                  return target.sign(...args);
                };
              }
              return target[name].bind(target);
            }
          })
        };
        const dashboard = await createDashboard(t, crypto);
        const { element, form, pageEvents } = dashboard;
        const bytes = new Uint8Array([1]);
        element("base").value = "0x1000";
        element("firmware").files = [{
          name: "old.bin", size: bytes.length,
          arrayBuffer: () => stage === "file read"
            ? pending.then(() => bytes.buffer) : Promise.resolve(bytes.buffer)
        }];
        if (stage !== "file read") await element("firmware").events.get("change")();
        const submit = () => form.events.get("submit")({ preventDefault() {} });
        const oldBuild = submit();
        if (stage === "signing") await signing;
        pageEvents.get("pagehide")();
        const hiddenBuildDisabled = element("pack").disabled;
        const hiddenBuild = submit();
        pageEvents.get("pageshow")?.();
        element("firmware").files = [{
          name: "new.bin", size: bytes.length,
          arrayBuffer: () => Promise.resolve(bytes.buffer)
        }];
        await element("firmware").events.get("change")();
        const newBuild = submit();
        if (stage === "signing") await newSigning;
        settle();
        await Promise.all([oldBuild, hiddenBuild]);
        const state = {
          busy: element("clear").disabled,
          status: element("status").textContent,
          result: element("result").open,
          error: element("error").hidden,
          download: element("download").getAttribute("href"),
          blob: dashboard.lastBlob
        };
        if (stage === "signing") settleNewSigning();
        await newBuild;
        assert.equal(hiddenBuildDisabled, true);
        assert.deepEqual(state, {
          busy: true, status: "Building your package in this browser…",
          result: false, error: true, download: undefined, blob: undefined
        });
        assert.equal(element("result").open, true);
        assert.equal(element("download").download, "new.suf2");
        assert.equal(element("error").hidden, true);
        assert.equal(element("clear").disabled, false);
      });
    }
  }
});

test("dashboard rejects unpackageable region and block budgets during preview", async t => {
  const { element } = await createDashboard(t);
  const fragmented = ihex(
    ...Array.from({ length: 1025 }, (_, index) => record(0, index * 2, [1])), eof
  );
  for (const [name, bytes, message] of [
    ["fragmented.hex", fragmented, /1024 regions/],
    ["large.bin", new Uint8Array(MAX_BYTES), /65536 block limit/]
  ]) {
    element("base").value = "0";
    element("firmware").files = [{ name, size: bytes.length, arrayBuffer: async () => bytes.buffer }];
    await element("firmware").events.get("change")();
    assert.equal(element("pack").disabled, true);
    assert.equal(element("firmware").getAttribute("aria-invalid"), "true");
    assert.match(element("firmware-error").textContent, message);
    assert.doesNotMatch(element("status").textContent, /Ready to build/);
  }
});

test("dashboard bounds inline ranges while retaining the complete expandable map", async t => {
  const { element } = await createDashboard(t);
  const bytes = ihex(
    ...Array.from({ length: 1024 }, (_, index) => record(0, index * 2, [1])), eof
  );
  element("firmware").files = [{
    name: "many-ranges.hex", size: bytes.length, arrayBuffer: async () => bytes.buffer
  }];
  await element("firmware").events.get("change")();
  assert.equal(element("pack").disabled, false);
  assert.ok(element("base-info").textContent.length < 400);
  assert.match(element("base-info").textContent, /1016 more/);
  assert.equal(element("firmware-ranges").hidden, false);
  const ranges = element("firmware-range-list").textContent.split("\n");
  assert.equal(ranges.length, 1024);
  assert.equal(ranges[0], "0x00000000 to 0x00000000");
  assert.equal(ranges.at(-1), "0x000007fe to 0x000007fe");
  element("firmware-ranges").open = true;
  await element("clear").events.get("click")();
  assert.equal(element("firmware-ranges").hidden, true);
  assert.equal(element("firmware-ranges").open, false);
  assert.equal(element("firmware-range-list").textContent, "");
});

test("dashboard validates metadata and previews sparse input before reviewing its package", async t => {
  const dashboard = await createDashboard(t);
  const { element, form } = dashboard;
  assert.equal(element("pack").disabled, true);
  assert.equal(element("encryption-options").hidden, true);
  assert.equal(element("signing-key-fields").hidden, true);
  assert.equal(element("master-key-fields").hidden, true);
  await selectSparseFirmware(dashboard);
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
  const packageBytes = new Uint8Array(await dashboard.lastBlob.arrayBuffer());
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
});

test("dashboard reuses the validated firmware parse when building", async t => {
  const dashboard = await createDashboard(t);
  const { element, form } = dashboard;
  const image = new Uint8Array([1, 2, 3]);
  let reads = 0;
  element("base").value = "0x1000";
  element("firmware").files = [{
    name: "image.bin", size: image.length,
    async arrayBuffer() {
      reads++;
      return image.slice().buffer;
    }
  }];
  await element("firmware").events.get("change")();
  assert.equal(reads, 1);
  assert.equal(element("pack").disabled, false);

  await form.events.get("submit")({ preventDefault() {} });

  assert.equal(reads, 1);
  assert.equal(element("error").hidden, true);
  assert.equal(element("result").open, true);
  assert.equal(element("image-size").textContent, "3 bytes");

  element("base").value = "0x2000";
  await element("base").events.get("change")();
  assert.equal(reads, 2);
  assert.match(element("base-info").textContent, /0x00002000/);
  await form.events.get("submit")({ preventDefault() {} });
  assert.equal(reads, 2);
});

test("dashboard validates, cancels and clears custom signing keys and permits re-entry", async t => {
  const dashboard = await createDashboard(t);
  const { element, form } = dashboard;
  await selectSparseFirmware(dashboard);
  const submit = form.events.get("submit");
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
  assert.equal(dashboard.focusedId, "download");
  assert.equal(element("key-pem").value, "");
  assert.equal(element("pack").disabled, true);
  assert.equal(element("status").textContent, "");
  assert.equal(element("open-signing-key").hidden, false);
  assert.equal(element("open-signing-key").textContent, "Enter signing key");
  element("close-result").events.get("click")();
  assert.match(element("status").textContent, /Package ready.*Validate your custom signing key/);
  element("open-signing-key").events.get("click")();
  assert.equal(element("key-entry").open, true);
  assert.equal(dashboard.focusedId, "key-pem");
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

  element("key-mode").value = "custom";
  element("key-mode").events.get("change")();
  element("signing-key-source-file").checked = false;
  element("signing-key-source-paste").checked = true;
  await element("signing-key-source-paste").events.get("change")();
  await element("clear").events.get("click")();
  assert.equal(element("signing-key-source-file").checked, true);
  assert.equal(element("signing-key-file-field").hidden, false);
  assert.equal(element("signing-key-pem-field").hidden, true);
});

test("dashboard validates encryption options and reviews encrypted results", async t => {
  const dashboard = await createDashboard(t);
  const { element, form } = dashboard;
  await selectSparseFirmware(dashboard);
  const submit = form.events.get("submit");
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
  assert.equal(dashboard.focusedId, "master-key-file");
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

test("dashboard reports active crypto failures, clears keys and restores controls without a download", async t => {
  for (const stage of ["randomness", "deriveKey", "encrypt"]) {
    await t.test(stage, async t => {
      const crypto = {
        getRandomValues(bytes) {
          if (stage === "randomness") throw new Error("Injected random failure");
          return webcrypto.getRandomValues(bytes);
        },
        subtle: new Proxy(webcrypto.subtle, {
          get(target, name) {
            if (name === stage) return () => { throw new Error(`Injected ${stage} failure`); };
            return target[name].bind(target);
          }
        })
      };
      const dashboard = await createDashboard(t, crypto);
      const { element, form } = dashboard;
      await selectSparseFirmware(dashboard);
      element("encryption-mode").value = "all";
      element("encryption-mode").events.get("change")();
      const custom = await createKey();
      for (const [mode, prefix, field, pem] of [
        ["key-mode", "signing-key", "key-pem", custom.pem],
        ["master-key-mode", "master-key", "master-key-pem", DEMO_MASTER_KEY_PEM]
      ]) {
        element(mode).value = "custom";
        element(mode).events.get("change")();
        element(`${prefix}-source-file`).checked = false;
        element(`${prefix}-source-paste`).checked = true;
        element(`${prefix}-source-paste`).events.get("change")();
        element(field).value = pem;
        element(field).events.get("input")();
        await element("confirm-key-entry").events.get("click")();
      }
      assert.equal(element("pack").disabled, false);
      await form.events.get("submit")({ preventDefault() {} });
      assert.equal(element("error").hidden, false);
      assert.match(element("error").textContent, /no package was produced/);
      assert.equal(element("key-pem").value, "");
      assert.equal(element("master-key-pem").value, "");
      assert.equal(element("clear").disabled, false);
      assert.equal(element("pack").disabled, true);
      assert.equal(element("result").open, false);
      assert.equal(element("view-package").hidden, true);
      assert.equal(dashboard.lastBlob, undefined);
    });
  }
});

test("dashboard shows coarse encoding progress and ignores it after page cleanup", async t => {
  let resume;
  const pending = new Promise(resolve => { resume = resolve; });
  let entered;
  const paused = new Promise(resolve => { entered = resolve; });
  let encryptions = 0;
  const crypto = {
    getRandomValues: webcrypto.getRandomValues.bind(webcrypto),
    subtle: new Proxy(webcrypto.subtle, {
      get(target, name) {
        if (name === "encrypt") return async (...args) => {
          if (++encryptions === 257) {
            entered();
            await pending;
          }
          return target.encrypt(...args);
        };
        return target[name].bind(target);
      }
    })
  };
  const { element, form, pageEvents } = await createDashboard(t, crypto);
  const bytes = new Uint8Array(512 * 256);
  element("base").value = "0x1000";
  element("firmware").files = [{
    name: "image.bin", size: bytes.length, arrayBuffer: async () => bytes.buffer
  }];
  await element("firmware").events.get("change")();
  element("encryption-mode").value = "all";
  element("encryption-mode").events.get("change")();
  const build = form.events.get("submit")({ preventDefault() {} });
  await paused;
  const progress = element("status").textContent;
  pageEvents.get("pagehide")();
  resume();
  await build;
  assert.match(progress, /256 of 513.*49%/);
  assert.equal(element("status").textContent, "");
  assert.equal(element("result").open, false);
  assert.equal(element("pack").disabled, true);
});

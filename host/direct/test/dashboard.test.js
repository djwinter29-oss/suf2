import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { readFile } from "node:fs/promises";
import { MAX_BYTES, normalizeSegments, parseAddress, parseFill, parseFirmware, parseFirmwareImage, parseIntelHex, parseElf, parseUf2 } from "../web/js/core/input.js";
import { hex, lowSSignature, packSigned, parseAesKey, parseProductId } from "../web/js/core/packer.js";
import { DEMO_PRIVATE_KEY_PEM, DEMO_ENCRYPTION_KEY_PEM } from "../web/js/ui/demo-key.js";

const encoder = new TextEncoder();
const productId = "00112233445566778899aabbccddeeff";
const order = BigInt("0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");
const int = bytes => BigInt(`0x${hex(bytes)}`);
const zero = bytes => assert.ok(bytes.every(byte => byte === 0));

async function createKey(curve = "P-256") {
  const pair = await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: curve }, true, ["sign", "verify"]);
  const der = new Uint8Array(await webcrypto.subtle.exportKey("pkcs8", pair.privateKey));
  const pem = `-----BEGIN PRIVATE KEY-----\n${Buffer.from(der).toString("base64")}\n-----END PRIVATE KEY-----`;
  der.fill(0);
  return { pem, publicKey: pair.publicKey };
}

test("bundled demo keys match the published fixtures and signing verifies with the trusted public key", async () => {
  const fixture = await readFile(new URL("../../../secret/signing-private.pem", import.meta.url), "utf8");
  assert.equal(DEMO_PRIVATE_KEY_PEM.trim(), fixture.trim());
  const aesFixture = await readFile(new URL("../../../secret/encryption-key.pem", import.meta.url), "utf8");
  assert.equal(DEMO_ENCRYPTION_KEY_PEM.trim(), aesFixture.trim());
  const publicPem = await readFile(new URL("../../../secret/signing-public.pem", import.meta.url), "utf8");
  const publicDer = Buffer.from(publicPem.replace(/-----[^-]+-----/g, "").replace(/\s/g, ""), "base64");
  const publicKey = await webcrypto.subtle.importKey("spki", publicDer, { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"]);
  const { manifest } = await packSigned({
    image: new Uint8Array([1, 2, 3]), base: 0x1000, productId, privateKeyPem: DEMO_PRIVATE_KEY_PEM
  }, webcrypto);
  const message = new Uint8Array(206);
  message.set(encoder.encode("SUF2-MANIFEST\0"));
  message.set(manifest.subarray(0, 192), 14);
  assert.equal(await webcrypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" },
    publicKey, manifest.subarray(192), message), true);
});

test("dashboard handles demo/custom signing and gated encryption without retaining user keys", async t => {
  const controls = new Map();
  const pageEvents = new Map();
  const element = id => {
    if (!controls.has(id)) {
      controls.set(id, {
        files: [], checked: false, hidden: false, disabled: false, textContent: "", events: new Map(),
        get value() { return this.inputValue ?? ""; },
        set value(value) { this.inputValue = value; if (!value) this.files = []; },
        addEventListener(name, listener) { this.events.set(name, listener); },
        dispatchEvent(event) { this.events.get(event.type)?.(event); return true; },
        focus() {},
        removeAttribute(name) { delete this[name]; }
      });
    }
    return controls.get(id);
  };
  const form = element("pack-form");
  form.reset = () => {
    for (const control of controls.values()) {
      control.value = "";
      control.checked = false;
    }
    element("key-mode").value = "demo";
    element("encryption-mode").value = "none";
    element("aes-key-mode").value = "demo";
    element("gap-fill").value = "0xFF";
  };
  t.after(() => pageEvents.get("pagehide")?.());
  for (const name of ["document", "window", "crypto", "DataTransfer"]) {
    const original = Object.getOwnPropertyDescriptor(globalThis, name);
    t.after(() => {
      if (original) Object.defineProperty(globalThis, name, original);
      else delete globalThis[name];
    });
  }
  Object.defineProperty(globalThis, "document", { configurable: true, value: { getElementById: element } });
  Object.defineProperty(globalThis, "window", {
    configurable: true, value: { addEventListener: (name, listener) => pageEvents.set(name, listener) }
  });
  Object.defineProperty(globalThis, "crypto", { configurable: true, value: webcrypto });
  Object.defineProperty(globalThis, "DataTransfer", {
    configurable: true, value: class {
      files = [];
      items = { add: file => this.files.push(file) };
    }
  });
  await import("../web/js/ui/app.js");
  Object.defineProperty(form, "elements", { get: () => [...controls.values()] });
  const loadImage = () => {
    element("firmware").files = [{ name: "demo.bin", size: 3, arrayBuffer: async () => new Uint8Array([1, 2, 3]).buffer }];
    element("product").value = productId;
    element("base").value = "0x1000";
  };
  const submit = () => form.events.get("submit")({ preventDefault() {} });
  element("key-mode").value = "demo";
  element("encryption-mode").value = "none";
  element("aes-key-mode").value = "demo";
  loadImage();
  await submit();
  assert.equal(element("result").hidden, false);
  assert.match(element("status").textContent, /public demo key: test only/);
  const demoSigningId = element("signing-id").textContent;

  let prevented = false;
  const chooseFirmware = () => element("firmware").events.get("click")({ preventDefault() { prevented = true; } });
  await chooseFirmware();
  assert.equal(prevented, false);
  const pickedImage = ihex(record(0, 0x1000, [4, 5, 6]), eof);
  const pickedFile = { name: "picked.IHEX", size: pickedImage.length, arrayBuffer: async () => pickedImage.buffer };
  window.showOpenFilePicker = async options => {
    assert.equal(options.multiple, false);
    assert.equal(options.excludeAcceptAllOption, false);
    assert.match(options.types[0].description, /All supported/);
    // Chromium combines explicit extensions with MIME-associated extensions.
    const mimeExtensions = { "application/octet-stream": [".bin", ".exe", ".com"] };
    const nativeFilters = options.types.map(type => [...new Set(Object.entries(type.accept)
      .flatMap(([mime, extensions]) => [...extensions, ...(mimeExtensions[mime] ?? [])]))]);
    assert.deepEqual(nativeFilters, [
      [".bin", ".hex", ".ihex", ".elf", ".axf", ".uf2"], [".bin"], [".hex", ".ihex"], [".elf", ".axf"], [".uf2"]
    ]);
    return [{ getFile: async () => pickedFile }];
  };
  await chooseFirmware();
  assert.equal(prevented, true);
  assert.equal(element("firmware").files[0], pickedFile);
  assert.equal(element("firmware-format").textContent, "Detected format: HEX");
  await submit();
  assert.equal(element("result").hidden, false);
  assert.equal(element("image-hash").textContent, hex(new Uint8Array(await webcrypto.subtle.digest("SHA-256", new Uint8Array([4, 5, 6])))));
  window.showOpenFilePicker = async () => { throw new DOMException("Cancelled", "AbortError"); };
  await chooseFirmware();
  assert.equal(element("firmware").files[0], pickedFile);
  assert.equal(element("error").hidden, true);
  assert.equal(element("result").hidden, false);
  window.showOpenFilePicker = async () => [{ getFile: async () => { throw new Error("File read denied"); } }];
  await chooseFirmware();
  assert.match(element("error").textContent, /Unable to select firmware: File read denied/);
  let finishPick;
  const pendingFile = new Promise(resolve => { finishPick = resolve; });
  window.showOpenFilePicker = async () => [{ getFile: () => pendingFile }];
  const pendingPick = chooseFirmware();
  element("clear").events.get("click")();
  finishPick(pickedFile);
  await pendingPick;
  assert.equal(element("firmware").files.length, 0);
  assert.equal(element("firmware-format").textContent, "No file selected.");
  delete window.showOpenFilePicker;
  loadImage();

  for (const [name, input, format, length] of [
    ["demo.BIN", new Uint8Array([1, 2, 3]), "BIN", 3],
    ["demo.hex", ihex(record(0, 0x1000, [1, 2, 3]), eof), "HEX", 3],
    ["demo.IHEX", ihex(record(0, 0x1000, [1, 2, 3]), eof), "HEX", 3],
    ["demo.elf", elfFixture(), "ELF", 3],
    ["demo.AXF", elfFixture(true), "ELF", 3],
    ["demo.UF2", uf2Fixture([{ address: 0x1000, data: [1, 2, 3, 4] }]), "UF2", 4]
  ]) {
    element("firmware").files = [{ name, size: input.length, arrayBuffer: async () => input.buffer }];
    element("base").value = format === "BIN" ? "0x1000" : "not a base";
    await element("firmware").events.get("change")();
    assert.equal(element("firmware-format").textContent, `Detected format: ${format}`);
    assert.equal(element("base-input").hidden, format !== "BIN");
    if (format !== "BIN") assert.match(element("base-info").textContent, /0x00001000/);
    await submit();
    assert.equal(element("result").hidden, false);
    assert.equal(element("image-size").textContent, `${length} bytes`);
    assert.equal(element("execution-base").textContent, "0x00001000");
  }
  for (const name of ["demo.txt", "firmware", "bin", "demo.bin.txt", "demo.exe", "demo.COM"]) {
    element("firmware").files = [{ name, size: 3, arrayBuffer: async () => new Uint8Array([1, 2, 3]).buffer }];
    await element("firmware").events.get("change")();
    assert.match(element("error").textContent, /extension/);
    assert.equal(element("result").hidden, true);
    await submit();
    assert.match(element("error").textContent, /extension/);
    assert.equal(element("result").hidden, true);
  }
  const sparse = ihex(record(0, 0x1000, [1]), record(0, 0x1002, [3]), eof);
  element("firmware").files = [{ name: "sparse.hex", size: sparse.length, arrayBuffer: async () => sparse.buffer }];
  await element("firmware").events.get("change")();
  assert.match(element("error").textContent, /gaps/);
  await submit();
  assert.match(element("error").textContent, /gaps/);
  assert.equal(element("result").hidden, true);
  assert.equal(element("hex-gap-controls").hidden, false);
  element("fill-gaps").checked = true;
  await element("fill-gaps").events.get("change")();
  assert.equal(element("error").hidden, true);
  assert.equal(element("gap-fill-options").hidden, false);
  assert.match(element("base-info").textContent, /0x00001000 to 0x00001003 \(exclusive\).*0xFF/);
  await submit();
  assert.equal(element("result").hidden, false);
  assert.equal(element("image-size").textContent, "3 bytes");
  assert.equal(element("image-hash").textContent, hex(new Uint8Array(await webcrypto.subtle.digest("SHA-256", new Uint8Array([1, 255, 3])))));
  assert.match(element("result-help").textContent, /Gap fill enabled \(0xFF\)/);
  element("gap-fill").value = "00";
  await element("gap-fill").events.get("change")();
  await submit();
  assert.equal(element("image-hash").textContent, hex(new Uint8Array(await webcrypto.subtle.digest("SHA-256", new Uint8Array([1, 0, 3])))));
  element("gap-fill").value = "0x100";
  await element("gap-fill").events.get("change")();
  assert.match(element("error").textContent, /two hexadecimal digits/);
  await submit();
  assert.equal(element("result").hidden, true);
  element("gap-fill").value = "0xFF";
  element("fill-gaps").checked = false;
  await element("fill-gaps").events.get("change")();
  assert.match(element("error").textContent, /gaps/);
  element("fill-gaps").checked = true;
  await element("fill-gaps").events.get("change")();

  let finishRead;
  const delayedRead = new Promise(resolve => { finishRead = resolve; });
  element("firmware").files = [{ name: "old.hex", size: 32, arrayBuffer: () => delayedRead }];
  const oldSelection = element("firmware").events.get("change")();
  assert.equal(element("fill-gaps").checked, false);
  assert.equal(element("gap-fill").value, "0xFF");
  loadImage();
  await element("firmware").events.get("change")();
  finishRead(sparse.buffer);
  await oldSelection;
  assert.equal(element("base-input").hidden, false);
  assert.match(element("base-info").textContent, /BIN has no address metadata/);
  assert.equal(element("error").hidden, true);

  element("firmware").files = [];
  await element("firmware").events.get("change")();
  assert.equal(element("error").hidden, true);
  assert.equal(element("firmware-format").textContent, "No file selected.");
  loadImage();
  element("base").value = "";
  await submit();
  assert.match(element("error").textContent, /Base must/);
  assert.equal(element("result").hidden, true);
  element("base").value = "0x1000";

  element("key-mode").value = "custom";
  element("key-mode").events.get("change")();
  assert.equal(element("custom-key").hidden, false);
  assert.equal(element("result").hidden, true);
  await submit();
  assert.match(element("error").textContent, /Choose exactly one private key source/);
  assert.equal(element("result").hidden, true);
  const { pem } = await createKey();
  for (const source of ["paste", "file"]) {
    element("key-pem").value = source === "paste" ? pem : "";
    element("key-file").files = source === "file" ? [{ size: pem.length, text: async () => pem }] : [];
    await submit();
    assert.equal(element("result").hidden, false);
    assert.doesNotMatch(element("status").textContent, /public demo key/);
    assert.notEqual(element("signing-id").textContent, demoSigningId);
    assert.equal(element("key-pem").value, "");
    assert.equal(element("key-file").value, "");
  }
  element("key-mode").value = "demo";
  element("key-mode").events.get("change")();
  element("encryption-mode").value = "all";
  element("encryption-mode").events.get("change")();
  assert.equal(element("encryption-options").hidden, false);
  await submit();
  assert.match(element("error").textContent, /Confirm the experimental/);
  assert.equal(element("result").hidden, true);
  element("encryption-confirm").checked = true;
  await submit();
  assert.equal(element("result").hidden, false);
  assert.equal(element("encrypted-blocks").textContent, "2");
  assert.match(element("encryption-summary").textContent, /including manifest/);
  assert.match(element("status").textContent, /public demo AES key provides no confidentiality/);
  assert.match(element("result-help").textContent, /shared AES-key lifetime budget is not enforced/);
  assert.equal(element("encryption-confirm").checked, false);
  const demoAesId = element("encryption-id").textContent;

  element("aes-key-mode").value = "custom";
  element("aes-key-mode").events.get("change")();
  assert.equal(element("custom-aes-key").hidden, false);
  element("encryption-confirm").checked = true;
  await submit();
  assert.match(element("error").textContent, /Choose exactly one AES key source/);
  assert.equal(element("result").hidden, true);
  const aes = createAesFixture();
  for (const source of ["paste", "file"]) {
    element("aes-key-pem").value = source === "paste" ? aes.pem : "";
    element("aes-key-file").files = source === "file" ? [{ size: aes.pem.length, text: async () => aes.pem }] : [];
    element("encryption-confirm").checked = true;
    await submit();
    assert.equal(element("result").hidden, false);
    assert.equal(element("encryption-id").textContent, hex(aes.id));
    assert.notEqual(element("encryption-id").textContent, demoAesId);
    assert.match(element("status").textContent, /Experimental encryption with your AES key/);
    assert.equal(element("aes-key-pem").value, "");
    assert.equal(element("aes-key-file").files.length, 0);
  }
  element("encryption-mode").value = "firmware";
  element("encryption-mode").events.get("change")();
  element("aes-key-mode").value = "demo";
  element("aes-key-mode").events.get("change")();
  element("encryption-confirm").checked = true;
  await submit();
  assert.equal(element("encrypted-blocks").textContent, "1");
  assert.equal(element("encryption-summary").textContent, "Firmware only");
  element("encryption-mode").value = "none";
  element("encryption-mode").events.get("change")();
  assert.equal(element("encryption-options").hidden, true);
  assert.equal(element("result").hidden, true);
  await submit();
  assert.equal(element("encrypted-blocks").textContent, "0");
  assert.equal(element("transport-profile").textContent, "Previous draft (flags 0)");
  element("clear").events.get("click")();
  assert.equal(element("key-mode").value, "demo");
  assert.equal(element("custom-key").hidden, true);
  assert.equal(element("encryption-mode").value, "none");
  assert.equal(element("aes-key-mode").value, "demo");
  assert.equal(element("custom-aes-key").hidden, true);
  assert.equal(element("encryption-options").hidden, true);
  assert.equal(element("result").hidden, true);
});

function aesPem(payload) {
  const body = Buffer.from(payload).toString("base64");
  return `-----BEGIN SUF2 AES-256 KEY-----\n${body.match(/.{1,64}/g).join("\n")}\n-----END SUF2 AES-256 KEY-----\n`;
}

function createAesFixture() {
  const id = Uint8Array.from({ length: 16 }, (_, index) => index + 1);
  const key = webcrypto.getRandomValues(new Uint8Array(32));
  const payload = new Uint8Array(57);
  payload.set(encoder.encode("SUF2AES1"));
  payload.set(id, 9);
  payload.set(key, 25);
  return { id, key, payload, pem: aesPem(payload) };
}

test("AES PEM parser preserves the key/ID and rejects malformed or ambiguous bundles", () => {
  const fixture = createAesFixture();
  const parsed = parseAesKey(fixture.pem);
  assert.deepEqual(parsed.id, fixture.id);
  assert.deepEqual(parsed.key, fixture.key);
  assert.equal(parsed.testOnly, false);
  assert.equal(parseAesKey(DEMO_ENCRYPTION_KEY_PEM).testOnly, true);
  assert.deepEqual(parseAesKey(fixture.pem.replace(/\n/g, "\r\n")).key, fixture.key);
  const wrongPrefix = fixture.payload.slice();
  wrongPrefix[0] ^= 1;
  const badFlags = fixture.payload.slice();
  badFlags[8] = 2;
  const zeroId = fixture.payload.slice();
  zeroId.fill(0, 9, 25);
  for (const pem of [
    "", "x".repeat(16385), `${fixture.pem}é`, DEMO_PRIVATE_KEY_PEM, JSON.stringify({ kty: "oct" }),
    `${fixture.pem}${fixture.pem}`, aesPem(wrongPrefix), aesPem(badFlags), aesPem(zeroId),
    aesPem(fixture.payload.slice(0, 56)), fixture.pem.replace("\n", "\n\n"),
    fixture.pem.replace("U1VG", "!!!!"), fixture.pem.replace(/(.{64})\n/, "$1")
  ]) assert.throws(() => parseAesKey(pem));
});

test("firmware-only and all-block packages decrypt independently with exact block-bound AAD", async () => {
  const fixture = createAesFixture();
  const image = Uint8Array.from({ length: 257 }, (_, index) => (index * 7) & 255);
  const base = 0x08004000;
  const aesKey = await webcrypto.subtle.importKey("raw", fixture.key, "AES-GCM", false, ["decrypt"]);
  const publicPem = await readFile(new URL("../../../secret/signing-public.pem", import.meta.url), "utf8");
  const publicDer = Buffer.from(publicPem.replace(/-----[^-]+-----/g, "").replace(/\s/g, ""), "base64");
  const signingKey = await webcrypto.subtle.importKey("spki", publicDer, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  for (const encryptionMode of ["firmware", "all"]) {
    const nonces = [];
    const crypto = {
      subtle: webcrypto.subtle,
      getRandomValues(value) { webcrypto.getRandomValues(value); nonces.push(value.slice()); return value; }
    };
    const result = await packSigned({
      image, base, productId, privateKeyPem: DEMO_PRIVATE_KEY_PEM, encryptionMode, encryptionKeyPem: fixture.pem
    }, crypto);
    assert.equal(result.bytes.length, 1536);
    assert.equal(result.encryptedBlocks, encryptionMode === "all" ? 3 : 2);
    assert.deepEqual(result.encryptionKeyId, fixture.id);
    assert.equal(nonces.length, result.encryptedBlocks);
    assert.equal(new Set(nonces.map(hex)).size, nonces.length);
    assert.deepEqual(result.packageId, new Uint8Array(await webcrypto.subtle.digest("SHA-256", result.manifest)).slice(0, 16));
    const recovered = [];
    for (let blockNo = 0; blockNo < 3; blockNo++) {
      const block = result.bytes.subarray(blockNo * 512, (blockNo + 1) * 512);
      const view = new DataView(block.buffer, block.byteOffset, block.byteLength);
      const useful = view.getUint32(68, true);
      const encrypted = encryptionMode === "all" || blockNo > 0;
      assert.equal(view.getUint32(48, true), encrypted ? 3 : 2);
      assert.equal(view.getUint32(12, true), blockNo === 0 ? 0 : base + (blockNo - 1) * 256);
      assert.equal(view.getUint32(20, true), blockNo);
      assert.equal(view.getUint32(24, true), 3);
      assert.equal(useful, blockNo === 2 ? 1 : 256);
      assert.deepEqual(block.subarray(32, 48), result.packageId);
      zero(block.subarray(100 + useful, 356));
      zero(block.subarray(356, 508));
      let content;
      if (encrypted) {
        assert.deepEqual(block.subarray(52, 68), fixture.id);
        const u32 = number => { const bytes = Buffer.alloc(4); bytes.writeUInt32LE(number); return bytes; };
        const aad = Buffer.concat([
          Buffer.from("SUF2-BLOCK-AEAD\0"), Buffer.from(result.packageId), u32(3), Buffer.from(fixture.id),
          u32(3), u32(blockNo), u32(blockNo === 0 ? 0 : base + (blockNo - 1) * 256), u32(useful)
        ]);
        const ciphertextAndTag = Buffer.concat([block.subarray(100, 100 + useful), block.subarray(84, 100)]);
        const parameters = { name: "AES-GCM", iv: block.subarray(72, 84), additionalData: aad, tagLength: 128 };
        content = new Uint8Array(await webcrypto.subtle.decrypt(parameters, aesKey, ciphertextAndTag));
        for (const position of [0, 16, 32, 36, 52, 56, 60, 64]) {
          const changed = Buffer.from(aad);
          changed[position] ^= 1;
          await assert.rejects(webcrypto.subtle.decrypt({ ...parameters, additionalData: changed }, aesKey, ciphertextAndTag));
        }
        const changedNonce = parameters.iv.slice();
        changedNonce[0] ^= 1;
        await assert.rejects(webcrypto.subtle.decrypt({ ...parameters, iv: changedNonce }, aesKey, ciphertextAndTag));
        for (const position of [0, ciphertextAndTag.length - 1]) {
          const changed = Buffer.from(ciphertextAndTag);
          changed[position] ^= 1;
          await assert.rejects(webcrypto.subtle.decrypt(parameters, aesKey, changed));
        }
      } else {
        zero(block.subarray(52, 68));
        zero(block.subarray(72, 100));
        content = block.subarray(100, 356);
      }
      if (blockNo === 0) assert.deepEqual(content, result.manifest);
      else recovered.push(content);
    }
    assert.deepEqual(new Uint8Array(Buffer.concat(recovered)), image);
    assert.deepEqual(result.imageDigest, new Uint8Array(await webcrypto.subtle.digest("SHA-256", image)));
    const message = Buffer.concat([Buffer.from("SUF2-MANIFEST\0"), result.manifest.subarray(0, 192)]);
    assert.equal(await webcrypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" },
      signingKey, result.manifest.subarray(192), message), true);
  }
});

test("encryption refuses invalid modes, missing keys/randomness, repeated nonces and crypto failures", async () => {
  const fixture = createAesFixture();
  const args = {
    image: new Uint8Array([1]), base: 0, productId, privateKeyPem: DEMO_PRIVATE_KEY_PEM,
    encryptionMode: "all", encryptionKeyPem: fixture.pem
  };
  await assert.rejects(packSigned({ ...args, encryptionMode: "unknown" }, webcrypto), /Choose none/);
  await assert.rejects(packSigned({ ...args, encryptionKeyPem: undefined }, webcrypto), /AES key PEM/);
  await assert.rejects(packSigned(args, { subtle: webcrypto.subtle }), /random generator/);
  await assert.rejects(packSigned(args, {
    subtle: webcrypto.subtle, getRandomValues: value => value.fill(1)
  }), /repeated a nonce/);
  await assert.rejects(packSigned(args, {
    subtle: webcrypto.subtle,
    getRandomValues() { throw new DOMException("test failure", "OperationError"); }
  }), /Unable to generate a secure nonce/);
  const failing = {
    subtle: new Proxy(webcrypto.subtle, {
      get(target, name) {
        if (name === "encrypt") return async () => { throw new DOMException("test failure", "OperationError"); };
        return target[name].bind(target);
      }
    }),
    getRandomValues: value => webcrypto.getRandomValues(value)
  };
  await assert.rejects(packSigned(args, failing), /AES-GCM encryption failed for block 0/);
});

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
  wide(elf64 ? 24 : 24, 0x1001);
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

test("ordinary UF2 preserves all addressed payload bytes and rejects unsupported or malformed input", async () => {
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
    image: new Uint8Array([1]), base: 0x1000, productId, privateKeyPem: DEMO_PRIVATE_KEY_PEM
  }, webcrypto);
  assert.throws(() => parseUf2(bytes), /SUF2 packages/);
});

test("real signed package verifies independently and has the exact SUF2 wire layout", async () => {
  const key = await createKey();
  const image = Uint8Array.from({ length: 257 }, (_, index) => (index * 7) & 255);
  const base = 0x08004000;
  const { bytes, manifest } = await packSigned({ image, base, productId, privateKeyPem: key.pem }, webcrypto);
  assert.equal(bytes.length, 1536);
  assert.equal(new TextDecoder().decode(manifest.subarray(0, 8)), "SUF2MFST");
  const m = new DataView(manifest.buffer);
  assert.equal(hex(manifest.subarray(8, 24)), productId);
  assert.equal(m.getUint32(24, true), base);
  assert.equal(m.getUint32(28, true), 257);
  zero(manifest.subarray(80, 192));
  const digest = new Uint8Array(await webcrypto.subtle.digest("SHA-256", image));
  assert.deepEqual(manifest.subarray(48, 80), digest);
  const point = new Uint8Array(await webcrypto.subtle.exportKey("raw", key.publicKey));
  assert.equal(point.length, 65);
  const keyId = new Uint8Array(await webcrypto.subtle.digest("SHA-256", point)).slice(0, 16);
  assert.deepEqual(manifest.subarray(32, 48), keyId);
  const independentKey = await webcrypto.subtle.importKey("raw", point, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  const message = new Uint8Array(206);
  message.set(encoder.encode("SUF2-MANIFEST\0"));
  message.set(manifest.subarray(0, 192), 14);
  const signature = manifest.subarray(192);
  assert.ok(int(signature.subarray(0, 32)) > 0n && int(signature.subarray(0, 32)) < order);
  assert.ok(int(signature.subarray(32)) > 0n && int(signature.subarray(32)) <= (order - 1n) / 2n);
  assert.equal(await webcrypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, independentKey, signature, message), true);
  message[33] ^= 1;
  assert.equal(await webcrypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, independentKey, signature, message), false);
  const packageId = new Uint8Array(await webcrypto.subtle.digest("SHA-256", manifest)).slice(0, 16);
  const v = new DataView(bytes.buffer);
  const reconstructed = new Uint8Array(512);
  for (let block = 0; block < 3; block++) {
    const offset = block * 512;
    assert.equal(v.getUint32(offset, true), 0x0a324655);
    assert.equal(v.getUint32(offset + 4, true), 0x9e5d5157);
    assert.equal(v.getUint32(offset + 8, true), 0x2001);
    assert.equal(v.getUint32(offset + 12, true), block === 0 ? 0 : base + (block - 1) * 256);
    assert.equal(v.getUint32(offset + 16, true), 476);
    assert.equal(v.getUint32(offset + 20, true), block);
    assert.equal(v.getUint32(offset + 24, true), 3);
    assert.equal(v.getUint32(offset + 28, true), 0x1e0424ed);
    assert.deepEqual(bytes.subarray(offset + 32, offset + 48), packageId);
    zero(bytes.subarray(offset + 48, offset + 68));
    assert.equal(v.getUint32(offset + 68, true), block === 2 ? 1 : 256);
    zero(bytes.subarray(offset + 72, offset + 100));
    zero(bytes.subarray(offset + 356, offset + 508));
    assert.equal(v.getUint32(offset + 508, true), 0x0ab16f30);
    if (block === 0) assert.deepEqual(bytes.subarray(offset + 100, offset + 356), manifest);
    else reconstructed.set(bytes.subarray(offset + 100, offset + 356), (block - 1) * 256);
  }
  assert.deepEqual(reconstructed.subarray(0, 257), image);
  zero(reconstructed.subarray(257));
});

test("signature canonicalization converts high-S and rejects invalid integers or DER", () => {
  const signature = new Uint8Array(64);
  signature[31] = 1;
  signature.set(Uint8Array.from(Buffer.from((order - 1n).toString(16), "hex")), 32);
  const low = lowSSignature(signature);
  assert.equal(int(low.subarray(32)), 1n);
  assert.equal(int(signature.subarray(32)), order - 1n);
  assert.throws(() => lowSSignature(new Uint8Array(70)), /P1363/);
  assert.throws(() => lowSSignature(new Uint8Array(64)), /integers/);
  signature.set(Uint8Array.from(Buffer.from(order.toString(16), "hex")), 32);
  assert.throws(() => lowSSignature(signature), /integers/);
});

test("packer rejects invalid identity, image range, unsupported PEM, and other curves", async () => {
  const key = await createKey();
  const args = { image: new Uint8Array([1]), base: 0, productId, privateKeyPem: key.pem };
  for (const patch of [
    { productId: "00" }, { image: new Uint8Array() }, { image: new Uint8Array(MAX_BYTES + 1) },
    { base: -1 }, { base: 0xffffffff, image: new Uint8Array([1, 2]) },
    { privateKeyPem: "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----" },
    { privateKeyPem: "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----" },
    { privateKeyPem: "-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----" },
    { privateKeyPem: `${key.pem}\n${key.pem}` }, { privateKeyPem: "x".repeat(65537) }
  ]) {
    await assert.rejects(packSigned({ ...args, ...patch }, webcrypto));
  }
  await assert.rejects(packSigned(args, {}), /WebCrypto/);
  const wrongCurve = await createKey("P-384");
  await assert.rejects(packSigned({ ...args, privateKeyPem: wrongCurve.pem }, webcrypto), /P-256/);
});

test("addresses, product IDs, and fill bytes require exact input forms", () => {
  assert.equal(parseAddress(" 0x08000000 "), 0x08000000);
  assert.equal(parseAddress("4096"), 4096);
  assert.equal(parseAddress("0x100000000", "End", true), 0x100000000);
  for (const input of ["", "-1", "1.2", "1e3", "FF", "0x100000000", "0x1p2", "0x", "Infinity"]) {
    assert.throws(() => parseAddress(input));
  }
  assert.equal(parseFill("FF"), 255);
  assert.equal(parseFill("0x00"), 0);
  for (const input of ["F", "100", "-1", "0x", "ZZ"]) assert.throws(() => parseFill(input));
  assert.equal(parseProductId(productId).length, 16);
  assert.throws(() => parseProductId(`${productId} `));
});

test("BIN respects execution bounds and explicit trailing fill", () => {
  const bytes = new Uint8Array([1, 2]);
  assert.deepEqual(parseFirmware(bytes, { format: "bin", base: 0xfffffffe }), bytes);
  assert.deepEqual(parseFirmware(bytes, { format: "bin", base: 8, end: 12, fill: 255 }), new Uint8Array([1, 2, 255, 255]));
  assert.throws(() => parseFirmware(bytes, { format: "bin", base: 0xffffffff }), /segment/);
  assert.throws(() => parseFirmware(bytes, { format: "bin", base: 8, end: 9, fill: 0 }), /outside/);
  assert.throws(() => parseFirmware(new Uint8Array(), { format: "bin", base: 0 }), /1 byte/);
  assert.throws(() => parseFirmware(new Uint8Array(MAX_BYTES + 1), { format: "bin", base: 0 }), /16 MiB/);
  assert.throws(() => parseFirmware(bytes, { format: "raw", base: 0 }), /Select BIN/);
  assert.equal(parseFirmware(new Uint8Array(MAX_BYTES), { format: "bin", base: 0 }).length, MAX_BYTES);
});

test("Intel HEX accepts all defined record types, extended addresses, and CRLF", () => {
  assert.deepEqual(readHex(ihex(record(0, 0x1000, [1, 2]), record(0, 0x1002, [3]), eof)), new Uint8Array([1, 2, 3]));
  const segment = ihex(record(2, 0, [0x01, 0x00]), record(0, 2, [7]), record(3, 0, [0, 0, 0x10, 2]), eof);
  assert.deepEqual(readHex(segment, { base: 0x1002 }), new Uint8Array([7]));
  const linear = [record(4, 0, [0x08, 0]), record(0, 0x1000, [8]), record(5, 0, [0x08, 0, 0x10, 0]), eof].join("\r\n");
  assert.deepEqual(readHex(encoder.encode(linear), { base: 0x08001000 }), new Uint8Array([8]));
  assert.deepEqual(readHex(ihex(record(4, 0, [255, 255]), record(0, 65535, [42]), eof), { base: 0xffffffff }), new Uint8Array([42]));
});

test("Intel HEX boundary crossings carry in linear mode and wrap only the offset in segment mode", () => {
  const linear = ihex(record(4, 0, [0x08, 0]), record(0, 0xfffe, [1, 2, 3, 4]), eof);
  const { image, base } = parseFirmwareImage(linear, { format: "hex" });
  assert.equal(base, 0x0800fffe);
  assert.deepEqual(image, new Uint8Array([1, 2, 3, 4]));
  assert.deepEqual(readHex(ihex(record(0, 0xffff, [1, 2]), eof), { base: 0xffff }), new Uint8Array([1, 2]));
  const wrapped = ihex(record(2, 0, [0x01, 0]), record(0, 0xffff, [1, 2]), eof);
  const segments = parseIntelHex(wrapped);
  assert.deepEqual(segments, [
    { address: 0x10fff, bytes: new Uint8Array([1]) }, { address: 0x1000, bytes: new Uint8Array([2]) }
  ]);
  assert.throws(() => parseFirmwareImage(wrapped, { format: "hex" }), /gaps/);
  const filled = normalizeSegments(segments, { base: 0x1000, end: 0x11000, fill: 0xee });
  const expected = new Uint8Array(65536).fill(0xee);
  expected[0] = 2;
  expected[65535] = 1;
  assert.deepEqual(filled, expected);
  const mixed = parseIntelHex(ihex(
    record(2, 0, [0x01, 0]), record(0, 0xffff, [1, 2]),
    record(4, 0, [0x08, 0]), record(0, 0xffff, [3, 4]), record(0, 0, [5]),
    record(2, 0, [0x02, 0]), record(0, 0xffff, [6, 7]), eof
  ));
  assert.deepEqual(mixed.map(segment => segment.address), [0x10fff, 0x1000, 0x0800ffff, 0x08000000, 0x11fff, 0x2000]);
  assert.deepEqual(mixed.flatMap(segment => [...segment.bytes]), [1, 2, 3, 4, 5, 6, 7]);
  assert.throws(() => parseFirmwareImage(ihex(
    record(2, 0, [0x01, 0]), record(0, 0xffff, [1, 2]), record(0, 0, [2]), eof
  ), { format: "hex" }), /overlapping/);
});

test("Intel HEX rejects malformed records, checksum errors, overflow, missing EOF, and overlap", () => {
  const data = record(0, 0x1000, [1, 2]);
  const cases = [
    [encoder.encode(`${data.slice(0, -2)}00\n${eof}`), /checksum/],
    [encoder.encode(":0100000001FE0\n" + eof), /malformed/],
    [encoder.encode(":0200000001FD\n" + eof), /length/],
    [encoder.encode(`:${"00".repeat(261)}\n${eof}`), /malformed/],
    [ihex(data), /EOF/],
    [ihex(eof, data), /after EOF/],
    [ihex(data, eof, eof), /after EOF/],
    [ihex(record(1, 1)), /EOF must/],
    [ihex(record(1, 0, [0])), /EOF must/],
    [ihex(record(6), eof), /unsupported record type/],
    [ihex(record(2, 1, [0, 0]), eof), /extended address/],
    [ihex(record(4, 0, [0]), eof), /extended address/],
    [ihex(record(3, 0, [0]), eof), /start address/],
    [ihex(record(5, 1, [0, 0, 0, 0]), eof), /start address/],
    [ihex(record(5, 0, [0, 0, 0, 0]), record(5, 0, [0, 0, 0, 0]), eof), /duplicate start/],
    [ihex(record(4, 0, [255, 255]), record(0, 65535, [1, 2]), eof), /overflow/],
    [ihex(data, record(0, 0x1001, [2]), eof), /overlapping/],
    [ihex(data, data, eof), /overlapping/],
    [ihex(eof), /no file-backed/],
    [encoder.encode("é"), /ASCII/],
    [encoder.encode(` ${data}\n${eof}`), /malformed/]
  ];
  for (const [input, pattern] of cases) assert.throws(() => readHex(input), pattern);
});

test("HEX sparse ranges require both explicit fields, exact lowest base, and include every byte", () => {
  const input = ihex(record(0, 0x1003, [3]), record(0, 0x1000, [1]), eof);
  assert.throws(() => readHex(input), /gaps/);
  assert.throws(() => readHex(input, { end: 0x1004 }), /together/);
  assert.throws(() => readHex(input, { fill: 255 }), /together/);
  assert.throws(() => readHex(input, { base: 0xfff, end: 0x1004, fill: 0 }), /lowest/);
  assert.throws(() => readHex(input, { base: 0x1001, end: 0x1004, fill: 0 }), /lowest/);
  assert.throws(() => readHex(input, { end: 0x1003, fill: 0 }), /outside/);
  assert.deepEqual(readHex(input, { end: 0x1006, fill: 255 }), new Uint8Array([1, 255, 255, 3, 255, 255]));
  assert.throws(() => readHex(input, { end: 0x1000 + MAX_BYTES + 1, fill: 0 }), /16 MiB/);
  assert.throws(() => readHex(input, { end: 0x1000, fill: 0 }), /above base/);
  assert.throws(() => readHex(input, { end: 0x1004, fill: 256 }), /one byte/);
});

test("HEX gap filling infers only the loaded span and preserves validation and size limits", () => {
  const options = { format: "hex", fillGaps: true, fill: 255 };
  const input = ihex(record(4, 0, [8, 0]), record(0, 0x1005, [6]), record(0, 0x1000, [1, 2]), eof);
  const { image, base } = parseFirmwareImage(input, options);
  assert.equal(base, 0x08001000);
  assert.deepEqual(image, new Uint8Array([1, 2, 255, 255, 255, 6]));
  assert.deepEqual(parseFirmware(input, { ...options, fill: 0 }), new Uint8Array([1, 2, 0, 0, 0, 6]));
  assert.throws(() => parseFirmwareImage(input, { format: "hex", fill: 255 }), /supplied together/);
  assert.throws(() => parseFirmwareImage(input, { ...options, fill: undefined }), /fill byte/);
  assert.throws(() => parseFirmwareImage(input, { ...options, end: 0x08001006 }), /no explicit end/);
  assert.throws(() => parseFirmwareImage(input, { ...options, fill: 256 }), /one byte/);
  assert.throws(() => parseFirmwareImage(input, { ...options, base: base - 1 }), /lowest/);
  assert.throws(() => parseFirmwareImage(input, { ...options, fillGaps: "true" }), /boolean/);
  const overlap = ihex(record(0, 0x1000, [1, 2]), record(0, 0x1001, [2]), eof);
  assert.throws(() => parseFirmwareImage(overlap, options), /overlapping/);
  const maximum = ihex(record(0, 0, [1]), record(4, 0, [0, 255]), record(0, 0xffff, [2]), eof);
  const maximumImage = parseFirmware(maximum, options);
  assert.equal(maximumImage.length, MAX_BYTES);
  assert.equal(maximumImage[0], 1);
  assert.equal(maximumImage[MAX_BYTES - 2], 255);
  assert.equal(maximumImage[MAX_BYTES - 1], 2);
  const oversized = ihex(record(0, 0, [1]), record(4, 0, [1, 0]), record(0, 0, [2]), eof);
  assert.throws(() => parseFirmwareImage(oversized, options), /16 MiB/);
  const top = ihex(record(4, 0, [255, 255]), record(0, 0xffff, [9]), eof);
  assert.deepEqual(parseFirmwareImage(top, options), { base: 0xffffffff, image: new Uint8Array([9]) });
});

for (const elf64 of [false, true]) {
  const name = elf64 ? "ELF64" : "ELF32";
  test(`${name} uses PT_LOAD physical addresses, excludes BSS, and ignores non-load segments`, () => {
    const input = elfFixture(elf64, [
      { address: 0x1000, data: [1, 2], memorySize: 99 },
      { address: 0x1002, data: [3] },
      { address: 0x1003, data: [], memorySize: 4096 },
      { address: 0x5000, data: [9], type: 4 }
    ]);
    assert.deepEqual(parseFirmware(input, { format: "elf", base: 0x1000 }), new Uint8Array([1, 2, 3]));
    assert.equal(parseElf(input).length, 2);
    assert.throws(() => parseFirmware(input, { format: "elf", base: 0x9000 }), /lowest/);
  });

  test(`${name} rejects malformed/truncated headers and invalid file-backed segments`, () => {
    const headerSize = elf64 ? 64 : 52;
    const mutations = [
      [view => view.setUint8(0, 0), /magic/],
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
      const input = elfFixture(elf64);
      mutate(new DataView(input.buffer));
      assert.throws(() => parseElf(input), pattern);
    }
    const input = elfFixture(elf64);
    assert.throws(() => parseElf(input.subarray(0, 15)), /magic/);
    assert.throws(() => parseElf(input.subarray(0, headerSize - 1)), /header is truncated/);
    assert.throws(() => parseElf(input.subarray(0, input.length - 1)), /file bytes/);
    if (elf64) {
      const wide = elfFixture(true);
      new DataView(wide.buffer).setBigUint64(64 + 24, 0x100000000n, true);
      assert.throws(() => parseElf(wide), /physical address/);
      new DataView(wide.buffer).setBigUint64(32, 1n << 63n, true);
      assert.throws(() => parseElf(wide), /table is out of bounds/);
    }
  });

  test(`${name} rejects overlaps and sparse/out-of-range data without silently dropping it`, () => {
    const parse = (bytes, options = {}) => parseFirmware(bytes, { format: "elf", base: 0x1000, ...options });
    assert.throws(() => parse(elfFixture(elf64, [{ address: 0x1000, data: [1, 2] }, { address: 0x1001, data: [2] }])), /overlapping/);
    const sparse = elfFixture(elf64, [{ address: 0x1000, data: [1] }, { address: 0x1003, data: [4] }]);
    assert.throws(() => parse(sparse), /gaps/);
    assert.throws(() => parse(sparse, { end: 0x1003, fill: 0 }), /outside/);
    assert.throws(() => parse(sparse, { base: 0xff0, end: 0x1004, fill: 0 }), /lowest/);
    assert.deepEqual(parse(sparse, { end: 0x1005, fill: 0 }), new Uint8Array([1, 0, 0, 4, 0]));
    assert.throws(() => parse(elfFixture(elf64, [{ address: 0x1000, data: [], memorySize: 100 }])), /no file-backed/);
  });
}

test("segment normalization rejects invalid values before allocating output", () => {
  const bytes = new Uint8Array([1]);
  assert.throws(() => normalizeSegments([{ address: 0, bytes }], { base: undefined }), /Base/);
  assert.throws(() => normalizeSegments([{ address: NaN, bytes }], { base: 0 }), /segment/);
  assert.throws(() => normalizeSegments([{ address: 0, bytes: [] }], { base: 0 }), /segment/);
  assert.throws(() => parseIntelHex(new Uint8Array(MAX_BYTES + 1)), /16 MiB/);
});

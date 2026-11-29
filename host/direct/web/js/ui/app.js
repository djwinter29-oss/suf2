import { MAX_BYTES, parseAddress, parseFill, parseFirmwareImage } from "../core/input.js?v=4";
import { hex, packSigned } from "../core/packer.js?v=5";
import { DEMO_PRIVATE_KEY_PEM, DEMO_ENCRYPTION_KEY_PEM } from "./demo-key.js?v=2";

const element = id => document.getElementById(id);
const form = element("pack-form");
let downloadUrl;
let selectionVersion = 0;

const addressText = address => `0x${address.toString(16).padStart(8, "0")}`;
const fillText = fill => `0x${fill.toString(16).padStart(2, "0").toUpperCase()}`;

function firmwareOptions(format) {
  const fillGaps = format === "hex" && element("fill-gaps").checked;
  return {
    format, fillGaps,
    base: format === "bin" ? parseAddress(element("base").value, "Base") : undefined,
    fill: fillGaps ? parseFill(element("gap-fill").value) : undefined
  };
}

function firmwareRange(base, length, options) {
  return options.fillGaps
    ? `Execution range: ${addressText(base)} to ${addressText(base + length)} (exclusive). Gap fill: ${fillText(options.fill)}.`
    : `Execution base: ${addressText(base)} (from firmware addresses)`;
}

function clearKey() {
  element("key-file").value = "";
  element("key-pem").value = "";
}

function clearAesKey() {
  element("aes-key-file").value = "";
  element("aes-key-pem").value = "";
}

element("key-mode").addEventListener("change", () => {
  clearKey();
  clearResult();
  element("custom-key").hidden = element("key-mode").value !== "custom";
});

element("encryption-mode").addEventListener("change", () => {
  clearAesKey();
  clearResult();
  element("encryption-confirm").checked = false;
  element("encryption-options").hidden = element("encryption-mode").value === "none";
});

element("aes-key-mode").addEventListener("change", () => {
  clearAesKey();
  clearResult();
  element("encryption-confirm").checked = false;
  element("custom-aes-key").hidden = element("aes-key-mode").value !== "custom";
});

function clearResult() {
  if (downloadUrl) URL.revokeObjectURL(downloadUrl);
  downloadUrl = undefined;
  element("download").removeAttribute("href");
  element("result").hidden = true;
  for (const id of [
    "image-size", "package-size", "package-id", "signing-id", "image-hash", "execution-base",
    "encryption-summary", "encryption-id", "encrypted-blocks", "transport-profile", "result-help"
  ]) element(id).textContent = "";
}

function reportError(message) {
  element("status").textContent = "";
  element("error").textContent = message;
  element("error").hidden = false;
  element("error").focus();
}

function formatFromFilename(name) {
  const extension = /\.([^.]+)$/.exec(name)?.[1].toLowerCase();
  if (extension === "bin") return "bin";
  if (extension === "hex" || extension === "ihex") return "hex";
  if (extension === "elf" || extension === "axf") return "elf";
  if (extension === "uf2") return "uf2";
  throw new Error("Select a firmware file with a .bin, .hex, .ihex, .elf, .axf or .uf2 extension.");
}

element("firmware").addEventListener("click", async event => {
  if (typeof window.showOpenFilePicker !== "function") return;
  event.preventDefault();
  const version = selectionVersion;
  try {
    const [handle] = await window.showOpenFilePicker({
      multiple: false,
      excludeAcceptAllOption: false,
      // A private MIME label avoids adding browser-associated .exe/.com extensions.
      types: [
        ["All supported firmware", [".bin", ".hex", ".ihex", ".elf", ".axf", ".uf2"]],
        ["BIN firmware", [".bin"]],
        ["Intel HEX firmware", [".hex", ".ihex"]],
        ["ELF firmware", [".elf", ".axf"]],
        ["UF2 firmware", [".uf2"]]
      ].map(([description, extensions]) => ({
        description, accept: { "application/x-suf2-firmware-source": extensions }
      }))
    });
    const file = await handle.getFile();
    if (version !== selectionVersion) return;
    const transfer = new DataTransfer();
    transfer.items.add(file);
    element("firmware").files = transfer.files;
    element("firmware").dispatchEvent(new Event("change", { bubbles: true }));
  } catch (error) {
    if (version !== selectionVersion || error.name === "AbortError") return;
    reportError(`Unable to select firmware: ${error.message}`);
  }
});

async function previewFirmware() {
  const version = ++selectionVersion;
  clearResult();
  element("status").textContent = "";
  element("error").hidden = true;
  element("error").textContent = "";
  const file = element("firmware").files[0];
  element("firmware-format").textContent = "No file selected.";
  element("base-input").hidden = true;
  element("base-info").textContent = "Select a firmware file to determine its execution base.";
  element("hex-gap-controls").hidden = true;
  element("gap-fill-options").hidden = !element("fill-gaps").checked;
  if (!file) return;
  let format;
  try {
    format = formatFromFilename(file.name);
    element("firmware-format").textContent = `Detected format: ${format.toUpperCase()}`;
    element("hex-gap-controls").hidden = format !== "hex";
    if (!file.size || file.size > MAX_BYTES) throw new Error("Select a firmware file from 1 byte to 16 MiB.");
    element("base-input").hidden = format !== "bin";
    if (format === "bin") {
      element("base-info").textContent = "BIN has no address metadata; enter its execution base.";
    } else {
      element("base-info").textContent = "Reading the execution base from the firmware…";
      const buffer = await file.arrayBuffer();
      if (version !== selectionVersion) return;
      const options = firmwareOptions(format);
      const { image, base } = parseFirmwareImage(new Uint8Array(buffer), options);
      element("base-info").textContent = firmwareRange(base, image.length, options);
    }
  } catch (error) {
    if (version !== selectionVersion) return;
    if (!format) element("firmware-format").textContent = "Unrecognized file extension.";
    else if (format !== "bin") element("base-info").textContent = "Unable to determine the execution base.";
    reportError(error.message);
  }
}

element("firmware").addEventListener("change", () => {
  element("fill-gaps").checked = false;
  element("gap-fill").value = "0xFF";
  return previewFirmware();
});
element("fill-gaps").addEventListener("change", previewFirmware);
element("gap-fill").addEventListener("change", previewFirmware);

element("clear").addEventListener("click", () => {
  selectionVersion++;
  form.reset();
  element("custom-key").hidden = true;
  element("custom-aes-key").hidden = true;
  element("encryption-options").hidden = true;
  clearKey();
  clearAesKey();
  clearResult();
  element("firmware-format").textContent = "No file selected.";
  element("base-input").hidden = true;
  element("hex-gap-controls").hidden = true;
  element("gap-fill-options").hidden = true;
  element("base-info").textContent = "Select a firmware file to determine its execution base.";
  element("error").hidden = true;
  element("error").textContent = "";
  element("status").textContent = "All inputs and the download have been cleared.";
  element("firmware").focus();
});

form.addEventListener("submit", async event => {
  event.preventDefault();
  clearResult();
  element("error").hidden = true;
  element("error").textContent = "";
  element("status").textContent = "Parsing firmware and building the signed package locally…";
  let privateKeyPem;
  let keyFile;
  let encryptionKeyPem;
  let aesKeyFile;
  const demo = element("key-mode").value === "demo";
  const encryptionMode = element("encryption-mode").value;
  const demoEncryption = element("aes-key-mode").value === "demo";
  try {
    const file = element("firmware").files[0];
    if (!file || !file.size || file.size > MAX_BYTES) throw new Error("Select a firmware file from 1 byte to 16 MiB.");
    const format = formatFromFilename(file.name);
    element("firmware-format").textContent = `Detected format: ${format.toUpperCase()}`;
    if (demo) {
      privateKeyPem = DEMO_PRIVATE_KEY_PEM;
    } else {
      if (element("key-mode").value !== "custom") throw new Error("Choose a supported signing key option.");
      keyFile = element("key-file").files[0];
      privateKeyPem = element("key-pem").value;
      if (Boolean(keyFile) === Boolean(privateKeyPem.trim())) throw new Error("Choose exactly one private key source: file or pasted PEM.");
      if (keyFile && (!keyFile.size || keyFile.size > 65536)) throw new Error("Private key file must be 1 byte to 64 KiB.");
      if (privateKeyPem.length > 65536) throw new Error("Pasted private key must be at most 64 KiB.");
    }
    if (!["none", "firmware", "all"].includes(encryptionMode)) throw new Error("Choose a supported encryption option.");
    if (encryptionMode !== "none") {
      if (!element("encryption-confirm").checked) throw new Error("Confirm the experimental encryption limitations before building.");
      if (demoEncryption) {
        encryptionKeyPem = DEMO_ENCRYPTION_KEY_PEM;
      } else {
        if (element("aes-key-mode").value !== "custom") throw new Error("Choose a supported AES key option.");
        aesKeyFile = element("aes-key-file").files[0];
        encryptionKeyPem = element("aes-key-pem").value;
        if (Boolean(aesKeyFile) === Boolean(encryptionKeyPem.trim())) throw new Error("Choose exactly one AES key source: file or pasted PEM.");
        if (aesKeyFile && (!aesKeyFile.size || aesKeyFile.size > 16384)) throw new Error("AES key file must be 1 byte to 16 KiB.");
        if (encryptionKeyPem.length > 16384) throw new Error("Pasted AES key must be at most 16 KiB.");
      }
    }
    const options = firmwareOptions(format);
    for (const control of form.elements) control.disabled = true;
    const { image, base } = parseFirmwareImage(new Uint8Array(await file.arrayBuffer()), options);
    if (format !== "bin") element("base-info").textContent = firmwareRange(base, image.length, options);
    if (keyFile) privateKeyPem = await keyFile.text();
    if (aesKeyFile) encryptionKeyPem = await aesKeyFile.text();
    keyFile = null;
    aesKeyFile = null;
    clearKey();
    clearAesKey();
    const result = await packSigned({
      image, base, productId: element("product").value, privateKeyPem, encryptionMode, encryptionKeyPem
    });
    privateKeyPem = null;
    encryptionKeyPem = null;
    downloadUrl = URL.createObjectURL(new Blob([result.bytes], { type: "application/octet-stream" }));
    element("download").href = downloadUrl;
    const stem = file.name.replace(/\.[^.]+$/, "").replace(/[^a-zA-Z0-9_-]/g, "_") || "firmware";
    element("download").download = `${stem}.suf2`;
    element("image-size").textContent = `${image.length.toLocaleString()} bytes`;
    element("package-size").textContent = `${result.bytes.length.toLocaleString()} bytes · ${result.bytes.length / 512} blocks`;
    element("package-id").textContent = hex(result.packageId);
    element("signing-id").textContent = hex(result.signingKeyId);
    element("image-hash").textContent = hex(result.imageDigest);
    element("execution-base").textContent = addressText(base);
    element("encryption-summary").textContent = encryptionMode === "none" ? "None"
      : encryptionMode === "firmware" ? "Firmware only" : "All blocks (including manifest)";
    element("encryption-id").textContent = encryptionMode === "none" ? "Not used" : hex(result.encryptionKeyId);
    element("encrypted-blocks").textContent = result.encryptedBlocks.toLocaleString();
    element("transport-profile").textContent = encryptionMode === "none" ? "Previous draft (flags 0)" : "Revised draft (flags 2/3)";
    element("result-help").textContent = encryptionMode === "none"
      ? "Signed, not encrypted. Confirm the product and execution range against your device policy."
      : "Experimental encrypted transport. Headers remain visible; the shared AES-key lifetime budget is not enforced.";
    if (options.fillGaps) {
      element("result-help").textContent += ` Gap fill enabled (${fillText(options.fill)}); all bytes in the displayed execution range are included.`;
    }
    element("result").hidden = false;
    const signingNotice = demo ? "Signed with the public demo key: test only, not for products." : "Signed with your key.";
    const encryptionNotice = encryptionMode === "none" ? "Firmware is not encrypted."
      : demoEncryption ? "Experimental encryption with the public demo AES key provides no confidentiality."
      : result.encryptionTestOnly ? "Experimental encryption with a test-only AES key; not for products."
      : "Experimental encryption with your AES key; not for products.";
    element("status").textContent = `Package ready. ${signingNotice} ${encryptionNotice} Key inputs cleared.`;
    element("download").focus();
  } catch (error) {
    reportError(error.message || "Packing failed.");
  } finally {
    privateKeyPem = null;
    keyFile = null;
    encryptionKeyPem = null;
    aesKeyFile = null;
    clearKey();
    clearAesKey();
    element("encryption-confirm").checked = false;
    for (const control of form.elements) control.disabled = false;
  }
});

window.addEventListener("pagehide", () => {
  selectionVersion++;
  clearKey();
  clearAesKey();
  clearResult();
});

if (!globalThis.crypto?.subtle) {
  reportError("WebCrypto is unavailable. Serve this dashboard over HTTPS or localhost in a supported browser.");
  element("pack").disabled = true;
}

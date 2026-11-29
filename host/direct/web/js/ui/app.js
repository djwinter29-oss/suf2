import { MAX_BYTES, parseAddress, parseFill, parseFirmwareSegments } from "../core/input.js?v=5";
import { hex, packSigned, parseTimestamp } from "../core/packer.js?v=6";
import { DEMO_PRIVATE_KEY_PEM, DEMO_MASTER_KEY_PEM } from "./demo-key.js?v=3";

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

function firmwareSummary(parsed, options) {
  const ranges = parsed.regions.map(region =>
    `${addressText(region.address)}-${addressText(region.address + region.bytes.length)}`
  );
  const label = parsed.regions.length === 1 ? "region" : "regions";
  const fill = options.fillGaps ? ` Gap fill ${fillText(options.fill)} is included in the signed image.` : "";
  return `${parsed.totalBytes.toLocaleString()} included bytes across ${parsed.regions.length} ${label}: ${ranges.join(", ")}.${fill}`;
}

function clearKey() {
  element("key-file").value = "";
  element("key-pem").value = "";
}

function clearMasterKey() {
  element("master-key-file").value = "";
  element("master-key-pem").value = "";
}

element("key-mode").addEventListener("change", () => {
  clearKey();
  clearResult();
  element("custom-key").hidden = element("key-mode").value !== "custom";
});

element("encryption-mode").addEventListener("change", () => {
  clearMasterKey();
  clearResult();
  element("encryption-options").hidden = element("encryption-mode").value === "none";
});

element("master-key-mode").addEventListener("change", () => {
  clearMasterKey();
  clearResult();
  element("custom-master-key").hidden = element("master-key-mode").value !== "custom";
});

function clearResult() {
  if (downloadUrl) URL.revokeObjectURL(downloadUrl);
  downloadUrl = undefined;
  element("download").removeAttribute("href");
  element("result").hidden = true;
  element("status").textContent = "";
  for (const id of [
    "image-size", "region-count", "family-id-result", "package-size", "signing-id",
    "manifest-size", "chunk-count", "fragment-count", "encryption-summary",
    "encryption-id", "encrypted-blocks", "transport-profile", "result-help"
  ]) element(id).textContent = "";
}

form.addEventListener("input", clearResult);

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
  element("base-info").textContent = "Select a firmware file to review its included address ranges.";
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
    const parsed = parseFirmwareSegments(new Uint8Array(await file.arrayBuffer()), firmwareOptions(format));
    if (version !== selectionVersion) return;
    element("base-info").textContent = firmwareSummary(parsed, firmwareOptions(format));
  } catch (error) {
    if (version !== selectionVersion) return;
    if (!format) element("firmware-format").textContent = "Unrecognized file extension.";
    else element("base-info").textContent = "Unable to validate the firmware address ranges.";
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
  element("custom-master-key").hidden = true;
  element("encryption-options").hidden = true;
  clearKey();
  clearMasterKey();
  clearResult();
  element("firmware-format").textContent = "No file selected.";
  element("base-input").hidden = true;
  element("hex-gap-controls").hidden = true;
  element("gap-fill-options").hidden = true;
  element("base-info").textContent = "Select a firmware file to review its included address ranges.";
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
  let masterKeyPem;
  let masterKeyFile;
  const demo = element("key-mode").value === "demo";
  const encryptionMode = element("encryption-mode").value;
  const demoEncryption = element("master-key-mode").value === "demo";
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
      if (demoEncryption) {
        masterKeyPem = DEMO_MASTER_KEY_PEM;
      } else {
        if (element("master-key-mode").value !== "custom") throw new Error("Choose a supported master-key option.");
        masterKeyFile = element("master-key-file").files[0];
        masterKeyPem = element("master-key-pem").value;
        if (Boolean(masterKeyFile) === Boolean(masterKeyPem.trim())) throw new Error("Choose exactly one master-key source: file or pasted PEM.");
        if (masterKeyFile && (!masterKeyFile.size || masterKeyFile.size > 16384)) throw new Error("Master-key file must be 1 byte to 16 KiB.");
        if (masterKeyPem.length > 16384) throw new Error("Pasted master key must be at most 16 KiB.");
      }
    }
    const options = firmwareOptions(format);
    for (const control of form.elements) control.disabled = true;
    const parsed = parseFirmwareSegments(new Uint8Array(await file.arrayBuffer()), options);
    element("base-info").textContent = firmwareSummary(parsed, options);
    if (keyFile) privateKeyPem = await keyFile.text();
    if (masterKeyFile) masterKeyPem = await masterKeyFile.text();
    keyFile = null;
    masterKeyFile = null;
    clearKey();
    clearMasterKey();
    const result = await packSigned({
      regions: parsed.regions,
      productName: element("product-name").value,
      signingKeyId: element("signing-key-id").value,
      familyId: parseAddress(element("family-id").value, "Family ID"),
      securityVersion: parseAddress(element("security-version").value, "Security version"),
      timestamp: parseTimestamp(element("timestamp").value),
      creator: element("creator").value,
      privateKeyPem,
      encryptionMode,
      masterKeyId: encryptionMode === "none" ? 0 : parseAddress(element("master-key-id").value, "Encryption master-key ID"),
      masterKeyPem
    });
    privateKeyPem = null;
    masterKeyPem = null;
    downloadUrl = URL.createObjectURL(new Blob([result.bytes], { type: "application/octet-stream" }));
    element("download").href = downloadUrl;
    const stem = file.name.replace(/\.[^.]+$/, "").replace(/[^a-zA-Z0-9_-]/g, "_") || "firmware";
    element("download").download = `${stem}.suf2`;
    element("image-size").textContent = `${result.includedBytes.toLocaleString()} bytes`;
    element("region-count").textContent = result.regionCount.toLocaleString();
    element("family-id-result").textContent = addressText(result.familyId);
    element("package-size").textContent = `${result.bytes.length.toLocaleString()} bytes · ${result.totalBlocks.toLocaleString()} blocks`;
    element("signing-id").textContent = String(result.signingKeyId);
    element("manifest-size").textContent = `${result.manifest.length.toLocaleString()} bytes`;
    element("chunk-count").textContent = result.chunkCount.toLocaleString();
    element("fragment-count").textContent = result.fragmentCount.toLocaleString();
    element("encryption-summary").textContent = encryptionMode === "none" ? "None"
      : encryptionMode === "firmware" ? "Firmware only" : "All blocks (including manifest)";
    element("encryption-id").textContent = encryptionMode === "none" ? "Not used" : String(result.encryptionMasterKeyId);
    element("encrypted-blocks").textContent = result.encryptedBlocks.toLocaleString();
    element("transport-profile").textContent = "SUF2 specification transport";
    element("result-help").textContent = encryptionMode === "none"
      ? "Signed, not encrypted. Confirm the family, product and every address range against device policy."
      : "Encrypted with a fresh package salt and HKDF-derived package key. Headers and image addresses remain visible.";
    if (parsed.filledGaps) element("result-help").textContent += " Explicitly requested gap-fill bytes are included in the signed region.";
    if (encryptionMode !== "none" && (demoEncryption || result.encryptionTestOnly)) {
      element("result-help").textContent += " The selected public/test master key provides no confidentiality.";
    }
    element("result").hidden = false;
    const signingNotice = demo ? "Signed with the public demo key: test only, not for products." : "Signed with your key.";
    const encryptionNotice = encryptionMode === "none" ? "Firmware is not encrypted."
      : demoEncryption ? "The public demo master key provides no confidentiality."
      : result.encryptionTestOnly ? "A test-only master key provides no confidentiality."
      : "Encrypted with the selected master key.";
    element("status").textContent = `Package ready. ${signingNotice} ${encryptionNotice} Key inputs cleared.`;
    element("download").focus();
  } catch (error) {
    reportError(error.message || "Packing failed.");
  } finally {
    privateKeyPem = null;
    keyFile = null;
    masterKeyPem = null;
    masterKeyFile = null;
    clearKey();
    clearMasterKey();
    for (const control of form.elements) control.disabled = false;
  }
});

window.addEventListener("pagehide", () => {
  selectionVersion++;
  clearKey();
  clearMasterKey();
  clearResult();
});

if (!globalThis.crypto?.subtle) {
  reportError("WebCrypto is unavailable. Serve this dashboard over HTTPS or localhost in a supported browser.");
  element("pack").disabled = true;
}

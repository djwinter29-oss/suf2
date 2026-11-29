import { MAX_BYTES, parseAddress, parseFill, parseFirmwareSegments } from "../core/input.js?v=6";
import {
  hex, packSigned, parseCreator, parseIdentifier, parseMasterKey, parseProductName, validateSigningKeyPem
} from "../core/packer.js?v=8";
import { DEMO_PRIVATE_KEY_PEM, DEMO_MASTER_KEY_PEM } from "./demo-key.js?v=4";

const element = id => document.getElementById(id);
const form = element("pack-form");
let downloadUrl;
let selectionVersion = 0;
let buildCheckVersion = 0;
let firmwarePreview;
let signingKeyConfirmed = false;
let masterKeyConfirmed = false;
let activeKeyKind;
let keyEntryVersion = 0;
let keyEntryRevertsToDemo = false;
let keyEntryPreviousConfirmed = false;
let keyEntryChanged = false;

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
    `${addressText(region.address)} to ${addressText(region.address + region.bytes.length - 1)}`
  );
  const label = parsed.regions.length === 1 ? "address range" : "address ranges";
  const fill = parsed.filledGaps ? ` Filled gaps with ${fillText(options.fill)}.` : "";
  return `${parsed.totalBytes.toLocaleString()} bytes across ${parsed.regions.length} ${label}: ${ranges.join(", ")}.${fill}`;
}

function firmwarePreviewMatches() {
  const file = element("firmware").files[0];
  return Boolean(file && firmwarePreview?.file === file &&
    firmwarePreview.base === element("base").value &&
    firmwarePreview.fillGaps === element("fill-gaps").checked &&
    firmwarePreview.fill === element("gap-fill").value);
}

async function updateBuildAvailability() {
  const version = ++buildCheckVersion;
  const button = element("pack");
  const hint = element("status");
  button.disabled = true;
  if (!globalThis.crypto?.subtle) {
    hint.textContent = "WebCrypto is unavailable; serve this page over HTTPS or localhost.";
    return;
  }
  try {
    if (!firmwarePreviewMatches()) throw new Error("Select and validate a firmware file to enable building.");
    if (!element("product-name").value.length) throw new Error("Enter a product name.");
    parseProductName(element("product-name").value);
    parseIdentifier(element("signing-key-id").value, "Signing-key ID");
    parseAddress(element("family-id").value, "Family ID");
    parseAddress(element("security-version").value, "Security version");
    parseCreator(element("creator").value);

    const signingMode = element("key-mode").value;
    if (signingMode === "custom") {
      if (!signingKeyConfirmed) throw new Error("Validate your custom signing key to continue.");
    } else if (signingMode !== "demo") {
      throw new Error("Choose a supported signing key option.");
    }

    const encryptionMode = element("encryption-mode").value;
    if (!["none", "firmware", "all"].includes(encryptionMode)) {
      throw new Error("Choose a supported encryption option.");
    }
    if (encryptionMode !== "none") {
      if (!globalThis.crypto.getRandomValues) throw new Error("A secure random generator is required for encryption.");
      parseIdentifier(element("master-key-id").value, "Encryption master-key ID");
      const masterKeyMode = element("master-key-mode").value;
      if (masterKeyMode === "custom") {
        if (!masterKeyConfirmed) throw new Error("Validate your custom encryption key to continue.");
      } else if (masterKeyMode !== "demo") {
        throw new Error("Choose a supported master-key option.");
      }
    }
    if (version !== buildCheckVersion) return;
    button.disabled = false;
    if (!element("error").hidden || element("result").open) hint.textContent = "";
    else if (!element("view-package").hidden) hint.textContent = "Package ready. Use View package to review or download.";
    else hint.textContent = "Ready to build.";
  } catch (error) {
    if (version !== buildCheckVersion) return;
    if (!element("error").hidden || element("result").open) hint.textContent = "";
    else if (!element("view-package").hidden) {
      hint.textContent = `Package ready. Use View package to review or download. ${error instanceof Error
        ? error.message : "Complete all required details to build another package."}`;
    }
    else hint.textContent = error instanceof Error ? error.message : "Complete all required details to enable building.";
  }
}

function clearKey() {
  element("key-file").value = "";
  element("key-pem").value = "";
}

function clearMasterKey() {
  element("master-key-file").value = "";
  element("master-key-pem").value = "";
}

function refreshKeyEntryButtons() {
  const signingCustom = element("key-mode").value === "custom";
  const masterCustom = element("master-key-mode").value === "custom";
  const signingButton = element("open-signing-key");
  const masterButton = element("open-master-key");
  signingButton.hidden = !signingCustom;
  masterButton.hidden = !masterCustom;
  signingButton.textContent = signingKeyConfirmed ? "Change signing key" : "Enter signing key";
  masterButton.textContent = masterKeyConfirmed ? "Change encryption key" : "Enter encryption key";
}

function openKeyEntry(kind, revertsToDemo = false) {
  activeKeyKind = kind;
  keyEntryRevertsToDemo = revertsToDemo;
  keyEntryChanged = false;
  keyEntryPreviousConfirmed = kind === "master" ? masterKeyConfirmed : signingKeyConfirmed;
  keyEntryVersion++;
  const isMaster = kind === "master";
  element("signing-key-fields").hidden = isMaster;
  element("master-key-fields").hidden = !isMaster;
  element("key-entry-title").textContent = isMaster
    ? "Enter your own encryption key" : "Enter your own signing key";
  element("key-entry-help").textContent = isMaster
    ? "Choose one SUF2 master-key source. It is processed locally and validated before use."
    : "Choose one private-key source. It is processed locally and validated before use.";
  element("key-entry-error").hidden = true;
  element("key-entry-error").textContent = "";
  refreshKeyEntryButtons();
  element("key-entry").showModal();
  element(isMaster ? "master-key-file" : "key-file").focus();
  return updateBuildAvailability();
}

function cancelKeyEntry() {
  const kind = activeKeyKind;
  if (!kind) return;
  keyEntryVersion++;
  activeKeyKind = undefined;
  if (kind === "master") {
    if (keyEntryRevertsToDemo) {
      clearMasterKey();
      masterKeyConfirmed = false;
      element("master-key-mode").value = "demo";
    } else if (keyEntryChanged) {
      clearMasterKey();
      masterKeyConfirmed = false;
    } else {
      masterKeyConfirmed = keyEntryPreviousConfirmed;
    }
  } else {
    if (keyEntryRevertsToDemo) {
      clearKey();
      signingKeyConfirmed = false;
      element("key-mode").value = "demo";
    } else if (keyEntryChanged) {
      clearKey();
      signingKeyConfirmed = false;
    } else {
      signingKeyConfirmed = keyEntryPreviousConfirmed;
    }
  }
  keyEntryRevertsToDemo = false;
  keyEntryChanged = false;
  element("key-entry-error").hidden = true;
  element("key-entry-error").textContent = "";
  if (element("key-entry").open) element("key-entry").close();
  refreshKeyEntryButtons();
  return updateBuildAvailability();
}

async function validateKeyEntry() {
  const kind = activeKeyKind;
  if (!kind) return;
  const generation = keyEntryVersion;
  const isMaster = kind === "master";
  const file = element(isMaster ? "master-key-file" : "key-file").files[0];
  let pem = element(isMaster ? "master-key-pem" : "key-pem").value;
  const maxBytes = isMaster ? 16384 : 65536;
  const label = isMaster ? "Master-key" : "Private key";
  const error = element("key-entry-error");
  const confirm = element("confirm-key-entry");
  if (confirm.disabled) return;
  confirm.disabled = true;
  error.hidden = true;
  error.textContent = "";
  try {
    if (Boolean(file) === Boolean(pem.trim())) {
      throw new Error(`Choose exactly one ${isMaster ? "master key" : "private key"} source: file or pasted PEM.`);
    }
    if (file && (!file.size || file.size > maxBytes)) {
      throw new Error(`${label} file must be 1 byte to ${isMaster ? "16" : "64"} KiB.`);
    }
    if (pem.length > maxBytes) {
      throw new Error(`Pasted ${isMaster ? "master key" : "private key"} must be at most ${isMaster ? "16" : "64"} KiB.`);
    }
    if (file) pem = await file.text();
    if (generation !== keyEntryVersion || activeKeyKind !== kind) return;
    if (isMaster) {
      const bundle = parseMasterKey(pem);
      bundle.key.fill(0);
      masterKeyConfirmed = true;
    } else {
      await validateSigningKeyPem(pem);
      if (generation !== keyEntryVersion || activeKeyKind !== kind) return;
      signingKeyConfirmed = true;
    }
    if (generation !== keyEntryVersion || activeKeyKind !== kind) return;
    activeKeyKind = undefined;
    keyEntryRevertsToDemo = false;
    keyEntryChanged = false;
    element("key-entry").close();
    refreshKeyEntryButtons();
    await updateBuildAvailability();
  } catch (validationError) {
    if (generation !== keyEntryVersion || activeKeyKind !== kind) return;
    error.textContent = validationError instanceof Error ? validationError.message : "The selected key is invalid.";
    error.hidden = false;
  } finally {
    pem = "";
    confirm.disabled = false;
  }
}

element("key-mode").addEventListener("change", () => {
  clearKey();
  signingKeyConfirmed = false;
  clearResult();
  refreshKeyEntryButtons();
  if (element("key-mode").value === "custom") return openKeyEntry("signing", true);
  return updateBuildAvailability();
});

element("encryption-mode").addEventListener("change", () => {
  clearMasterKey();
  masterKeyConfirmed = false;
  clearResult();
  const encrypted = element("encryption-mode").value !== "none";
  element("encryption-options").hidden = !encrypted;
  refreshKeyEntryButtons();
  if (encrypted && element("master-key-mode").value === "custom") return openKeyEntry("master");
  return updateBuildAvailability();
});

element("master-key-mode").addEventListener("change", () => {
  clearMasterKey();
  masterKeyConfirmed = false;
  clearResult();
  refreshKeyEntryButtons();
  if (element("master-key-mode").value === "custom") return openKeyEntry("master", true);
  return updateBuildAvailability();
});

element("cancel-key-entry").addEventListener("click", cancelKeyEntry);
element("open-signing-key").addEventListener("click", () => {
  clearResult();
  return openKeyEntry("signing");
});
element("open-master-key").addEventListener("click", () => {
  clearResult();
  return openKeyEntry("master");
});
element("key-entry").addEventListener("cancel", event => {
  event.preventDefault();
  cancelKeyEntry();
});
element("confirm-key-entry").addEventListener("click", validateKeyEntry);

for (const [kind, ids] of [
  ["signing", ["key-file", "key-pem"]],
  ["master", ["master-key-file", "master-key-pem"]]
]) {
  for (const id of ids) {
    for (const eventName of ["input", "change"]) {
      element(id).addEventListener(eventName, () => {
        keyEntryVersion++;
        if (activeKeyKind === kind) keyEntryChanged = true;
        if (kind === "master") masterKeyConfirmed = false;
        else signingKeyConfirmed = false;
        element("key-entry-error").hidden = true;
        element("key-entry-error").textContent = "";
        clearResult();
        refreshKeyEntryButtons();
        return updateBuildAvailability();
      });
    }
  }
}

function clearResult() {
  if (downloadUrl) URL.revokeObjectURL(downloadUrl);
  downloadUrl = undefined;
  element("download").removeAttribute("href");
  element("view-package").hidden = true;
  if (element("result").open) element("result").close();
  element("status").textContent = "";
  for (const id of [
    "image-size", "region-count", "family-id-result", "package-size", "signing-id",
    "manifest-size", "chunk-count", "fragment-count", "encryption-summary",
    "encryption-id", "encrypted-blocks", "transport-profile", "result-help"
  ]) element(id).textContent = "";
}

form.addEventListener("input", () => {
  clearResult();
  return updateBuildAvailability();
});
form.addEventListener("change", () => {
  clearResult();
  return updateBuildAvailability();
});
element("view-package").addEventListener("click", () => {
  element("status").textContent = "";
  element("result").showModal();
});
element("close-result").addEventListener("click", () => element("result").close());
element("result").addEventListener("close", () => {
  if (!element("view-package").hidden) void updateBuildAvailability();
});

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
  firmwarePreview = undefined;
  clearResult();
  element("status").textContent = "";
  element("error").hidden = true;
  element("error").textContent = "";
  const file = element("firmware").files[0];
  element("base-input").hidden = true;
  element("base-info").textContent = "Select a file to preview the addresses included in the package.";
  element("hex-gap-controls").hidden = true;
  element("gap-fill-options").hidden = !element("fill-gaps").checked;
  void updateBuildAvailability();
  if (!file) return;
  let format;
  try {
    format = formatFromFilename(file.name);
    element("hex-gap-controls").hidden = format !== "hex";
    if (!file.size || file.size > MAX_BYTES) throw new Error("Select a firmware file from 1 byte to 16 MiB.");
    element("base-input").hidden = format !== "bin";
    const parsed = parseFirmwareSegments(new Uint8Array(await file.arrayBuffer()), firmwareOptions(format));
    if (version !== selectionVersion) return;
    element("base-info").textContent = `${format.toUpperCase()} · ${firmwareSummary(parsed, firmwareOptions(format))}`;
    firmwarePreview = {
      file,
      base: element("base").value,
      fillGaps: element("fill-gaps").checked,
      fill: element("gap-fill").value
    };
    await updateBuildAvailability();
  } catch (error) {
    if (version !== selectionVersion) return;
    element("base-info").textContent = !format
      ? "Unrecognized file extension."
      : "Unable to validate the firmware address ranges.";
    reportError(error.message);
    await updateBuildAvailability();
  }
}

element("firmware").addEventListener("change", () => {
  element("fill-gaps").checked = false;
  element("gap-fill").value = "0xFF";
  return previewFirmware();
});
element("fill-gaps").addEventListener("change", previewFirmware);
element("gap-fill").addEventListener("change", previewFirmware);
element("base").addEventListener("change", previewFirmware);

element("clear").addEventListener("click", () => {
  selectionVersion++;
  keyEntryVersion++;
  activeKeyKind = undefined;
  firmwarePreview = undefined;
  form.reset();
  signingKeyConfirmed = false;
  masterKeyConfirmed = false;
  keyEntryRevertsToDemo = false;
  keyEntryPreviousConfirmed = false;
  keyEntryChanged = false;
  element("encryption-options").hidden = true;
  clearKey();
  clearMasterKey();
  if (element("key-entry").open) element("key-entry").close();
  refreshKeyEntryButtons();
  clearResult();
  element("base-input").hidden = true;
  element("hex-gap-controls").hidden = true;
  element("gap-fill-options").hidden = true;
  element("base-info").textContent = "Select a file to preview the addresses included in the package.";
  element("error").hidden = true;
  element("error").textContent = "";
  element("status").textContent = "";
  element("firmware").focus();
  return updateBuildAvailability();
});

form.addEventListener("submit", async event => {
  event.preventDefault();
  clearResult();
  element("error").hidden = true;
  element("error").textContent = "";
  element("status").textContent = "Building your package in this browser…";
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
    element("base-info").textContent = `${format.toUpperCase()} · ${firmwareSummary(parsed, options)}`;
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
      timestamp: BigInt(Math.floor(Date.now() / 1000)),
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
      ? "Signed, not encrypted. Check the family ID and address ranges before using it."
      : "Selected content is encrypted. Addresses and package headers remain visible.";
    if (parsed.filledGaps) element("result-help").textContent += ` Gap bytes were added using ${fillText(options.fill)}.`;
    if (demo) element("result-help").textContent += " Signed with the public demo key; development use only.";
    if (encryptionMode !== "none" && (demoEncryption || result.encryptionTestOnly)) {
      element("result-help").textContent += " The selected demo/test key is public and does not protect firmware.";
    }
    element("view-package").hidden = false;
    element("status").textContent = "";
    element("result").showModal();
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
    signingKeyConfirmed = false;
    masterKeyConfirmed = false;
    refreshKeyEntryButtons();
    for (const control of form.elements) control.disabled = false;
    await updateBuildAvailability();
  }
});

window.addEventListener("pagehide", () => {
  selectionVersion++;
  keyEntryVersion++;
  activeKeyKind = undefined;
  signingKeyConfirmed = false;
  masterKeyConfirmed = false;
  keyEntryRevertsToDemo = false;
  keyEntryPreviousConfirmed = false;
  keyEntryChanged = false;
  clearKey();
  clearMasterKey();
  if (element("key-entry").open) element("key-entry").close();
  refreshKeyEntryButtons();
  clearResult();
  void updateBuildAvailability();
});

void updateBuildAvailability();

if (!globalThis.crypto?.subtle) {
  reportError("WebCrypto is unavailable. Serve this dashboard over HTTPS or localhost in a supported browser.");
  element("pack").disabled = true;
}

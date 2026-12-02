// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import {
  MAX_BYTES, detectFormat, parseAddress, parseFill, parseFirmwareSegments
} from "../core/input/index.js";
import { parseMasterKey, validateSigningKeyPem } from "../core/keys/index.js";
import {
  hex, packSigned, parseCreator, parseIdentifier, parseProductName, validatePackageLimits
} from "../core/output/index.js";
import { DEMO_PRIVATE_KEY_PEM, DEMO_MASTER_KEY_PEM } from "./demo-key.js";

const element = id => document.getElementById(id);
const form = element("pack-form");
const buildValidationFields = [
  "product-name", "signing-key-id", "family-id", "security-version", "creator", "master-key-id"
];
const buildFieldLabels = {
  "product-name": "Product name",
  "signing-key-id": "Signing key ID",
  "family-id": "Target family ID",
  "security-version": "Security version",
  creator: "Creator",
  "master-key-id": "Encryption key ID"
};
const keySourcePrefix = kind => kind === "master" ? "master-key" : "signing-key";
const keySourceFieldId = (kind, source) => kind === "master" ? `master-key-${source}` : `key-${source}`;
let downloadUrl;
let selectionVersion = 0;
let buildVersion = 0;
let building = false;
let pageActive = true;
let firmwarePreview;
let signingKeyConfirmed = false;
let masterKeyConfirmed = false;
let activeKeyKind;
let keyEntryVersion = 0;
let keyEntryRevertsToDemo = false;
let keyEntryPreviousConfirmed = false;
let keyEntryChanged = false;

function clearFieldError(id) {
  const field = element(id);
  field.removeAttribute("aria-invalid");
  const error = element(`${id}-error`);
  error.textContent = "";
  error.hidden = true;
}

function showFieldError(id, message) {
  const field = element(id);
  field.setAttribute("aria-invalid", "true");
  const error = element(`${id}-error`);
  error.textContent = message;
  error.hidden = false;
}

function clearBuildFieldErrors() {
  for (const id of buildValidationFields) clearFieldError(id);
}

function keySourceIsFile(kind) {
  return element(`${keySourcePrefix(kind)}-source-file`).checked;
}

function updateKeySourceVisibility(kind) {
  const prefix = keySourcePrefix(kind);
  const useFile = keySourceIsFile(kind);
  element(`${prefix}-file-field`).hidden = !useFile;
  element(`${prefix}-pem-field`).hidden = useFile;
}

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
  const ranges = parsed.regions.slice(0, 8).map(region =>
    `${addressText(region.address)} to ${addressText(region.address + region.bytes.length - 1)}`
  );
  const label = parsed.regions.length === 1 ? "address range" : "address ranges";
  const remaining = parsed.regions.length - ranges.length;
  const more = remaining ? `; ${remaining} more (see All address ranges)` : "";
  const fill = parsed.filledGaps ? ` Filled gaps with ${fillText(options.fill)}.` : "";
  return `${parsed.totalBytes.toLocaleString()} bytes across ${parsed.regions.length} ${label}: ${ranges.join(", ")}${more}.${fill}`;
}

function showFirmwareSummary(parsed, options, format) {
  element("base-info").textContent = `${format.toUpperCase()} · ${firmwareSummary(parsed, options)}`;
  element("firmware-ranges").hidden = parsed.regions.length <= 8;
  element("firmware-range-list").textContent = parsed.regions.length <= 8 ? ""
    : parsed.regions.map(region =>
      `${addressText(region.address)} to ${addressText(region.address + region.bytes.length - 1)}`
    ).join("\n");
}

function clearFirmwareRanges() {
  element("firmware-ranges").hidden = true;
  element("firmware-ranges").open = false;
  element("firmware-range-list").textContent = "";
}

function firmwarePreviewMatches(preview = firmwarePreview) {
  const file = element("firmware").files[0];
  return Boolean(file && preview?.file === file &&
    preview.base === element("base").value &&
    preview.fillGaps === element("fill-gaps").checked &&
    preview.fill === element("gap-fill").value);
}

function setBuilding(value) {
  building = value;
  for (const control of form.elements) control.disabled = value;
}

function updateBuildAvailability() {
  const button = element("pack");
  const hint = element("status");
  let invalidField;
  const validateField = (id, validate) => {
    try {
      validate();
    } catch (error) {
      invalidField = id;
      showFieldError(id, error instanceof Error ? error.message : "Check this value.");
      throw error;
    }
  };
  clearBuildFieldErrors();
  button.disabled = true;
  if (building || !pageActive) return;
  if (!globalThis.crypto?.subtle) {
    hint.textContent = "WebCrypto is unavailable; serve this page over HTTPS or localhost.";
    return;
  }
  try {
    if (!firmwarePreviewMatches()) throw new Error("Select and validate a firmware file to enable building.");
    validateField("product-name", () => {
      if (!element("product-name").value.length) throw new Error("Enter a product name.");
      parseProductName(element("product-name").value);
    });
    validateField("signing-key-id", () => parseIdentifier(element("signing-key-id").value, "Signing-key ID"));
    validateField("family-id", () => parseAddress(element("family-id").value, "Family ID"));
    validateField("security-version", () => parseAddress(element("security-version").value, "Security version"));
    validateField("creator", () => parseCreator(element("creator").value));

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
      validateField("master-key-id", () => parseIdentifier(element("master-key-id").value, "Encryption master-key ID"));
      const masterKeyMode = element("master-key-mode").value;
      if (masterKeyMode === "custom") {
        if (!masterKeyConfirmed) throw new Error("Validate your custom encryption key to continue.");
      } else if (masterKeyMode !== "demo") {
        throw new Error("Choose a supported master-key option.");
      }
    }
    button.disabled = false;
    if (!element("error").hidden || element("result").open) hint.textContent = "";
    else if (!element("view-package").hidden) hint.textContent = "Package ready. Use View package to review or download.";
    else hint.textContent = "Ready to build.";
  } catch (error) {
    if (!element("error").hidden || element("result").open) hint.textContent = "";
    else if (!element("view-package").hidden) {
      hint.textContent = `Package ready. Use View package to review or download. ${error instanceof Error
        ? error.message : "Complete all required details to build another package."}`;
    }
    else hint.textContent = invalidField
      ? `Correct ${buildFieldLabels[invalidField]} to enable building.`
      : error instanceof Error ? error.message : "Complete all required details to enable building.";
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

function clearKeyEntryErrors(kind) {
  const kinds = kind ? [kind] : ["signing", "master"];
  for (const entryKind of kinds) {
    for (const source of ["file", "pem"]) {
      const field = element(keySourceFieldId(entryKind, source));
      field.removeAttribute("aria-invalid");
      field.removeAttribute("aria-describedby");
    }
  }
  element("key-entry-error").hidden = true;
  element("key-entry-error").textContent = "";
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
  updateKeySourceVisibility(kind);
  clearKeyEntryErrors();
  refreshKeyEntryButtons();
  element("key-entry").showModal();
  element(keySourceFieldId(kind, keySourceIsFile(kind) ? "file" : "pem")).focus();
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
  clearKeyEntryErrors(kind);
  if (element("key-entry").open) element("key-entry").close();
  refreshKeyEntryButtons();
  return updateBuildAvailability();
}

async function validateKeyEntry() {
  const kind = activeKeyKind;
  if (!kind) return;
  const generation = keyEntryVersion;
  const isMaster = kind === "master";
  const useFile = keySourceIsFile(kind);
  const fileField = element(keySourceFieldId(kind, "file"));
  const pemField = element(keySourceFieldId(kind, "pem"));
  const file = useFile ? fileField.files[0] : undefined;
  let pem = useFile ? "" : pemField.value;
  const maxBytes = isMaster ? 16384 : 65536;
  const label = isMaster ? "Master-key" : "Private key";
  const error = element("key-entry-error");
  const confirm = element("confirm-key-entry");
  if (confirm.disabled) return;
  confirm.disabled = true;
  clearKeyEntryErrors(kind);
  try {
    if (useFile && !file) throw new Error(`Select a ${isMaster ? "master-key" : "private-key"} file.`);
    if (!useFile && !pem.trim()) throw new Error(`Paste a ${isMaster ? "master key" : "private key"}.`);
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
    updateBuildAvailability();
  } catch (validationError) {
    if (generation !== keyEntryVersion || activeKeyKind !== kind) return;
    error.textContent = validationError instanceof Error ? validationError.message : "The selected key is invalid.";
    error.hidden = false;
    const invalidField = useFile ? fileField : pemField;
    invalidField.setAttribute("aria-invalid", "true");
    invalidField.setAttribute("aria-describedby", "key-entry-error");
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

for (const kind of ["signing", "master"]) {
  const prefix = keySourcePrefix(kind);
  for (const source of ["file", "paste"]) {
    element(`${prefix}-source-${source}`).addEventListener("change", () => {
      updateKeySourceVisibility(kind);
      if (keySourceIsFile(kind)) element(keySourceFieldId(kind, "pem")).value = "";
      else element(keySourceFieldId(kind, "file")).value = "";
      keyEntryVersion++;
      if (activeKeyKind === kind) keyEntryChanged = true;
      if (kind === "master") masterKeyConfirmed = false;
      else signingKeyConfirmed = false;
      clearKeyEntryErrors(kind);
      clearResult();
      refreshKeyEntryButtons();
      return updateBuildAvailability();
    });
  }
}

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
        clearKeyEntryErrors(kind);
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
  if (building || !pageActive) return;
  clearResult();
  return updateBuildAvailability();
});
form.addEventListener("change", () => {
  if (building || !pageActive) return;
  clearResult();
  return updateBuildAvailability();
});
element("view-package").addEventListener("click", () => {
  element("status").textContent = "";
  element("result").showModal();
});
element("close-result").addEventListener("click", () => element("result").close());
element("result").addEventListener("close", () => {
  if (!element("view-package").hidden) updateBuildAvailability();
});

function reportError(message) {
  element("status").textContent = "";
  element("error").textContent = message;
  element("error").hidden = false;
  element("error").focus();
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
  clearFirmwareRanges();
  for (const id of ["firmware", "base", "gap-fill"]) clearFieldError(id);
  clearResult();
  element("status").textContent = "";
  element("error").hidden = true;
  element("error").textContent = "";
  const selection = {
    file: element("firmware").files[0],
    base: element("base").value,
    fillGaps: element("fill-gaps").checked,
    fill: element("gap-fill").value
  };
  const { file } = selection;
  const isCurrent = () => version === selectionVersion && firmwarePreviewMatches(selection);
  element("base-input").hidden = true;
  element("base-info").textContent = "Select a file to preview the addresses included in the package.";
  element("hex-gap-controls").hidden = true;
  element("gap-fill-options").hidden = !element("fill-gaps").checked;
  updateBuildAvailability();
  if (!file) return;
  let format;
  let fieldErrorShown = false;
  try {
    format = detectFormat(file.name);
    element("hex-gap-controls").hidden = format !== "hex";
    if (!file.size || file.size > MAX_BYTES) throw new Error("Select a firmware file from 1 byte to 16 MiB.");
    element("base-input").hidden = format !== "bin";
    let options;
    try {
      options = firmwareOptions(format);
    } catch (error) {
      const fieldId = format === "bin" ? "base"
        : format === "hex" && element("fill-gaps").checked ? "gap-fill" : "firmware";
      showFieldError(fieldId, error instanceof Error ? error.message : "Check this value.");
      fieldErrorShown = true;
      throw error;
    }
    let parsed;
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      if (!isCurrent()) return;
      parsed = parseFirmwareSegments(bytes, options);
      validatePackageLimits(parsed.regions);
    } catch (error) {
      if (!isCurrent()) return;
      showFieldError("firmware", error instanceof Error ? error.message : "Unable to validate this file.");
      fieldErrorShown = true;
      throw error;
    }
    if (!isCurrent()) return;
    showFirmwareSummary(parsed, options, format);
    firmwarePreview = selection;
    updateBuildAvailability();
  } catch (error) {
    if (!isCurrent()) return;
    if (!fieldErrorShown) {
      showFieldError("firmware", error instanceof Error ? error.message : "Unable to validate this file.");
    }
    element("base-info").textContent = !format
      ? "Unrecognized file extension."
      : "Unable to validate the firmware address ranges.";
    reportError(error.message);
    updateBuildAvailability();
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
  clearFirmwareRanges();
  form.reset();
  signingKeyConfirmed = false;
  masterKeyConfirmed = false;
  keyEntryRevertsToDemo = false;
  keyEntryPreviousConfirmed = false;
  keyEntryChanged = false;
  element("encryption-options").hidden = true;
  clearKey();
  clearMasterKey();
  clearKeyEntryErrors();
  for (const id of ["firmware", "base", "gap-fill"]) clearFieldError(id);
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
  if (building || !pageActive) return;
  const version = ++buildVersion;
  setBuilding(true);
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
    const format = detectFormat(file.name);
    if (demo) {
      privateKeyPem = DEMO_PRIVATE_KEY_PEM;
    } else {
      if (element("key-mode").value !== "custom") throw new Error("Choose a supported signing key option.");
      const useSigningFile = keySourceIsFile("signing");
      keyFile = useSigningFile ? element("key-file").files[0] : null;
      privateKeyPem = useSigningFile ? "" : element("key-pem").value;
      if (useSigningFile && !keyFile) throw new Error("Select a private-key file.");
      if (!useSigningFile && !privateKeyPem.trim()) throw new Error("Paste a private key.");
      if (keyFile && (!keyFile.size || keyFile.size > 65536)) throw new Error("Private key file must be 1 byte to 64 KiB.");
      if (privateKeyPem.length > 65536) throw new Error("Pasted private key must be at most 64 KiB.");
    }
    if (!["none", "firmware", "all"].includes(encryptionMode)) throw new Error("Choose a supported encryption option.");
    if (encryptionMode !== "none") {
      if (demoEncryption) {
        masterKeyPem = DEMO_MASTER_KEY_PEM;
      } else {
        if (element("master-key-mode").value !== "custom") throw new Error("Choose a supported master-key option.");
        const useMasterFile = keySourceIsFile("master");
        masterKeyFile = useMasterFile ? element("master-key-file").files[0] : null;
        masterKeyPem = useMasterFile ? "" : element("master-key-pem").value;
        if (useMasterFile && !masterKeyFile) throw new Error("Select a master-key file.");
        if (!useMasterFile && !masterKeyPem.trim()) throw new Error("Paste a master key.");
        if (masterKeyFile && (!masterKeyFile.size || masterKeyFile.size > 16384)) throw new Error("Master-key file must be 1 byte to 16 KiB.");
        if (masterKeyPem.length > 16384) throw new Error("Pasted master key must be at most 16 KiB.");
      }
    }
    const options = firmwareOptions(format);
    const bytes = new Uint8Array(await file.arrayBuffer());
    if (version !== buildVersion) return;
    const parsed = parseFirmwareSegments(bytes, options);
    showFirmwareSummary(parsed, options, format);
    if (keyFile) {
      privateKeyPem = await keyFile.text();
      if (version !== buildVersion) return;
    }
    if (masterKeyFile) {
      masterKeyPem = await masterKeyFile.text();
      if (version !== buildVersion) return;
    }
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
      masterKeyPem,
      onProgress({ completedBlocks, totalBlocks }) {
        if (version !== buildVersion) return;
        const percent = Math.floor(completedBlocks * 100 / totalBlocks);
        element("status").textContent =
          `Encoding package blocks: ${completedBlocks.toLocaleString()} of ${totalBlocks.toLocaleString()} (${percent}%).`;
      }
    });
    privateKeyPem = null;
    masterKeyPem = null;
    if (version !== buildVersion) return;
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
    if (version === buildVersion) reportError(error.message || "Packing failed.");
  } finally {
    privateKeyPem = null;
    keyFile = null;
    masterKeyPem = null;
    masterKeyFile = null;
    if (version === buildVersion) {
      clearKey();
      clearMasterKey();
      signingKeyConfirmed = false;
      masterKeyConfirmed = false;
      refreshKeyEntryButtons();
      setBuilding(false);
      updateBuildAvailability();
    }
  }
});

window.addEventListener("pagehide", () => {
  pageActive = false;
  buildVersion++;
  setBuilding(false);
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
  updateBuildAvailability();
});

window.addEventListener("pageshow", () => {
  pageActive = true;
  updateBuildAvailability();
});

updateBuildAvailability();

if (!globalThis.crypto?.subtle) {
  reportError("WebCrypto is unavailable. Serve this dashboard over HTTPS or localhost in a supported browser.");
  element("pack").disabled = true;
}

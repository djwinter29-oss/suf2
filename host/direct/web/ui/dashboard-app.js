// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import { MAX_BYTES, detectFormat, parseAddress, parseFirmwareSegments } from "../core/input/index.js";
import {
  hex, packSigned, parseCreator, parseIdentifier, parseProductName
} from "../core/output/index.js";
import { DEMO_PRIVATE_KEY_PEM, DEMO_MASTER_KEY_PEM } from "./demo-key.js";
import { createFirmwarePreview } from "./firmware-preview.js";
import { createKeyEntryController } from "./key-entry.js";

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
let downloadUrl;
let buildVersion = 0;
let building = false;
let pageActive = true;
let firmware;
let keyEntry;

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

const addressText = address => `0x${address.toString(16).padStart(8, "0")}`;
const fillText = fill => `0x${fill.toString(16).padStart(2, "0").toUpperCase()}`;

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
    if (!firmware.matches()) throw new Error("Select and validate a firmware file to enable building.");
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
      if (!keyEntry.isConfirmed("signing")) throw new Error("Validate your custom signing key to continue.");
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
        if (!keyEntry.isConfirmed("master")) throw new Error("Validate your custom encryption key to continue.");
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

firmware = createFirmwarePreview({
  element, addressText, fillText, clearFieldError, showFieldError, clearResult,
  reportError, updateBuildAvailability
});
keyEntry = createKeyEntryController({ element, clearResult, updateBuildAvailability });
keyEntry.refreshButtons();

element("clear").addEventListener("click", () => {
  firmware.reset();
  form.reset();
  keyEntry.reset();
  element("encryption-options").hidden = true;
  for (const id of ["firmware", "base", "gap-fill"]) clearFieldError(id);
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
      const useSigningFile = keyEntry.keySourceIsFile("signing");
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
        const useMasterFile = keyEntry.keySourceIsFile("master");
        masterKeyFile = useMasterFile ? element("master-key-file").files[0] : null;
        masterKeyPem = useMasterFile ? "" : element("master-key-pem").value;
        if (useMasterFile && !masterKeyFile) throw new Error("Select a master-key file.");
        if (!useMasterFile && !masterKeyPem.trim()) throw new Error("Paste a master key.");
        if (masterKeyFile && (!masterKeyFile.size || masterKeyFile.size > 16384)) throw new Error("Master-key file must be 1 byte to 16 KiB.");
        if (masterKeyPem.length > 16384) throw new Error("Pasted master key must be at most 16 KiB.");
      }
    }
    const options = firmware.options(format);
    let parsed = firmware.parsedFor(format);
    if (!parsed) {
      const bytes = new Uint8Array(await file.arrayBuffer());
      if (version !== buildVersion) return;
      parsed = parseFirmwareSegments(bytes, options);
    }
    firmware.showSummary(parsed, options, format);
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
    keyEntry.clearInputs();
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
      keyEntry.afterBuild();
      setBuilding(false);
      updateBuildAvailability();
    }
  }
});

window.addEventListener("pagehide", () => {
  pageActive = false;
  buildVersion++;
  setBuilding(false);
  firmware.invalidate();
  keyEntry.pagehide();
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

form.setAttribute("data-suf2-dashboard-ready", "true");

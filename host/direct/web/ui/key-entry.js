// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import { parseMasterKey, validateSigningKeyPem } from "../core/keys/index.js";

const keySourcePrefix = kind => kind === "master" ? "master-key" : "signing-key";
const keySourceFieldId = (kind, source) => kind === "master" ? `master-key-${source}` : `key-${source}`;

export function createKeyEntryController({ element, clearResult, updateBuildAvailability }) {
  let signingKeyConfirmed = false;
  let masterKeyConfirmed = false;
  let activeKeyKind;
  let keyEntryVersion = 0;
  let keyEntryRevertsToDemo = false;
  let keyEntryPreviousConfirmed = false;
  let keyEntryChanged = false;

  function keySourceIsFile(kind) {
    return element(`${keySourcePrefix(kind)}-source-file`).checked;
  }

  function updateKeySourceVisibility(kind) {
    const prefix = keySourcePrefix(kind);
    const useFile = keySourceIsFile(kind);
    element(`${prefix}-file-field`).hidden = !useFile;
    element(`${prefix}-pem-field`).hidden = useFile;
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

  function refreshButtons() {
    const signingCustom = element("key-mode").value === "custom";
    const masterCustom = element("master-key-mode").value === "custom";
    const signingButton = element("open-signing-key");
    const masterButton = element("open-master-key");
    signingButton.hidden = !signingCustom;
    masterButton.hidden = !masterCustom;
    signingButton.textContent = signingKeyConfirmed ? "Change signing key" : "Enter signing key";
    masterButton.textContent = masterKeyConfirmed ? "Change encryption key" : "Enter encryption key";
  }

  function open(kind, revertsToDemo = false) {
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
    refreshButtons();
    element("key-entry").showModal();
    element(keySourceFieldId(kind, keySourceIsFile(kind) ? "file" : "pem")).focus();
    return updateBuildAvailability();
  }

  function cancel() {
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
    } else if (keyEntryRevertsToDemo) {
      clearKey();
      signingKeyConfirmed = false;
      element("key-mode").value = "demo";
    } else if (keyEntryChanged) {
      clearKey();
      signingKeyConfirmed = false;
    } else {
      signingKeyConfirmed = keyEntryPreviousConfirmed;
    }
    keyEntryRevertsToDemo = false;
    keyEntryChanged = false;
    clearKeyEntryErrors(kind);
    if (element("key-entry").open) element("key-entry").close();
    refreshButtons();
    return updateBuildAvailability();
  }

  async function validate() {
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
      refreshButtons();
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
    refreshButtons();
    if (element("key-mode").value === "custom") return open("signing", true);
    return updateBuildAvailability();
  });

  element("encryption-mode").addEventListener("change", () => {
    clearMasterKey();
    masterKeyConfirmed = false;
    clearResult();
    const encrypted = element("encryption-mode").value !== "none";
    element("encryption-options").hidden = !encrypted;
    refreshButtons();
    if (encrypted && element("master-key-mode").value === "custom") return open("master");
    return updateBuildAvailability();
  });

  element("master-key-mode").addEventListener("change", () => {
    clearMasterKey();
    masterKeyConfirmed = false;
    clearResult();
    refreshButtons();
    if (element("master-key-mode").value === "custom") return open("master", true);
    return updateBuildAvailability();
  });

  element("cancel-key-entry").addEventListener("click", cancel);
  element("open-signing-key").addEventListener("click", () => {
    clearResult();
    return open("signing");
  });
  element("open-master-key").addEventListener("click", () => {
    clearResult();
    return open("master");
  });
  element("key-entry").addEventListener("cancel", event => {
    event.preventDefault();
    cancel();
  });
  element("confirm-key-entry").addEventListener("click", validate);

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
        refreshButtons();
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
          refreshButtons();
          return updateBuildAvailability();
        });
      }
    }
  }

  return {
    isConfirmed: kind => kind === "master" ? masterKeyConfirmed : signingKeyConfirmed,
    keySourceIsFile,
    clearInputs() {
      clearKey();
      clearMasterKey();
    },
    afterBuild() {
      clearKey();
      clearMasterKey();
      signingKeyConfirmed = false;
      masterKeyConfirmed = false;
      refreshButtons();
    },
    reset() {
      keyEntryVersion++;
      activeKeyKind = undefined;
      keyEntryRevertsToDemo = false;
      keyEntryPreviousConfirmed = false;
      keyEntryChanged = false;
      signingKeyConfirmed = false;
      masterKeyConfirmed = false;
      clearKey();
      clearMasterKey();
      clearKeyEntryErrors();
      updateKeySourceVisibility("signing");
      updateKeySourceVisibility("master");
      if (element("key-entry").open) element("key-entry").close();
      refreshButtons();
    },
    pagehide() {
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
      refreshButtons();
    },
    refreshButtons
  };
}

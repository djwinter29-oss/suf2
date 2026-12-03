// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import { MAX_BYTES, detectFormat, parseAddress, parseFill, parseFirmwareSegments } from "../core/input/index.js";
import { validatePackageLimits } from "../core/output/index.js";

export function createFirmwarePreview({
  element, addressText, fillText, clearFieldError, showFieldError, clearResult,
  reportError, updateBuildAvailability
}) {
  let selectionVersion = 0;
  let firmwarePreview;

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

  function showSummary(parsed, options, format) {
    element("base-info").textContent = `${format.toUpperCase()} · ${firmwareSummary(parsed, options)}`;
    element("firmware-ranges").hidden = parsed.regions.length <= 8;
    element("firmware-range-list").textContent = parsed.regions.length <= 8 ? ""
      : parsed.regions.map(region =>
        `${addressText(region.address)} to ${addressText(region.address + region.bytes.length - 1)}`
      ).join("\n");
  }

  function clearRanges() {
    element("firmware-ranges").hidden = true;
    element("firmware-ranges").open = false;
    element("firmware-range-list").textContent = "";
  }

  function matches(preview = firmwarePreview) {
    const file = element("firmware").files[0];
    return Boolean(file && preview?.file === file &&
      preview.base === element("base").value &&
      preview.fillGaps === element("fill-gaps").checked &&
      preview.fill === element("gap-fill").value);
  }

  async function previewFirmware() {
    const version = ++selectionVersion;
    firmwarePreview = undefined;
    clearRanges();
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
    const isCurrent = () => version === selectionVersion && matches(selection);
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
      showSummary(parsed, options, format);
      firmwarePreview = { ...selection, format, parsed };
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

  element("firmware").addEventListener("change", () => {
    element("fill-gaps").checked = false;
    element("gap-fill").value = "0xFF";
    return previewFirmware();
  });
  element("fill-gaps").addEventListener("change", previewFirmware);
  element("gap-fill").addEventListener("change", previewFirmware);
  element("base").addEventListener("change", previewFirmware);

  return {
    matches,
    options: firmwareOptions,
    parsedFor(format) {
      if (!matches() || firmwarePreview.format !== format) return undefined;
      const parsed = firmwarePreview.parsed;
      firmwarePreview.parsed = undefined;
      return parsed;
    },
    showSummary,
    reset() {
      selectionVersion++;
      firmwarePreview = undefined;
      clearRanges();
    },
    invalidate() {
      selectionVersion++;
      if (firmwarePreview) firmwarePreview.parsed = undefined;
    }
  };
}

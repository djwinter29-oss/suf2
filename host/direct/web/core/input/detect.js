// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
import { fail } from "./shared.js";

export function detectFormat(name) {
  const extension = /\.([^.]+)$/.exec(name)?.[1].toLowerCase();
  if (extension === "bin") return "bin";
  if (extension === "hex" || extension === "ihex") return "hex";
  if (extension === "elf" || extension === "axf") return "elf";
  if (extension === "uf2") return "uf2";
  return fail("Select a firmware file with a .bin, .hex, .ihex, .elf, .axf or .uf2 extension.");
}

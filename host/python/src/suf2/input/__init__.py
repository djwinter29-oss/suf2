# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Firmware image input: format readers (here), regions and file loading."""

from suf2.input.elf import read_elf
from suf2.input.intel_hex import read_intel_hex
from suf2.input.regions import Segment
from suf2.input.uf2 import read_uf2


def read(extension: str, data: bytes, base: int) -> list[Segment]:
    extension = extension.lower()
    if extension == ".bin":
        return [(base, data)] if data else []
    if extension == ".hex":
        return read_intel_hex(data)
    if extension == ".elf":
        return read_elf(data)
    if extension == ".uf2":
        return read_uf2(data)
    raise ValueError("Input must be a .bin, .hex, .elf or .uf2 file")


__all__ = ["read", "read_elf", "read_intel_hex", "read_uf2"]

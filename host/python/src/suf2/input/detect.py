# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
from suf2.bounds import (
    MAX_ELF_INPUT_SIZE,
    MAX_HEX_INPUT_SIZE,
    MAX_IMAGE_SIZE,
    MAX_UF2_FILE_SIZE,
)
from suf2.errors import SUF2Error
from suf2.input.elf import read_elf
from suf2.input.intel_hex import read_intel_hex
from suf2.input.regions import Segment
from suf2.input.uf2 import read_uf2

_INPUT_LIMITS = {
    ".bin": (MAX_IMAGE_SIZE, "Input file exceeds the 16 MiB limit."),
    ".hex": (MAX_HEX_INPUT_SIZE, "Intel HEX input file exceeds 64 MiB."),
    ".elf": (MAX_ELF_INPUT_SIZE, "ELF input file exceeds 64 MiB."),
    ".uf2": (MAX_UF2_FILE_SIZE, "UF2 input exceeds the 32 MiB limit."),
}
_DEFAULT_INPUT_LIMIT = _INPUT_LIMITS[".bin"]


def input_limit(extension: str) -> tuple[int, str]:
    return _INPUT_LIMITS.get(extension.lower(), _DEFAULT_INPUT_LIMIT)


def read(extension: str, data: bytes, base: int) -> list[Segment]:
    extension = extension.lower()
    if extension not in _INPUT_LIMITS:
        raise SUF2Error("Input must be a .bin, .hex, .elf or .uf2 file")
    limit, error = input_limit(extension)
    if len(data) > limit:
        raise SUF2Error(error)
    if extension == ".bin":
        return [(base, data)] if data else []
    if extension == ".hex":
        return read_intel_hex(data)
    if extension == ".elf":
        return read_elf(data)
    if extension == ".uf2":
        return read_uf2(data)
    raise SUF2Error("Input must be a .bin, .hex, .elf or .uf2 file")

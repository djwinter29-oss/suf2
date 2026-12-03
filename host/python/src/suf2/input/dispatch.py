# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
from collections.abc import Callable
from typing import NamedTuple

from suf2.bounds import (
    MAX_ELF_INPUT_SIZE,
    MAX_HEX_INPUT_SIZE,
    MAX_IMAGE_SIZE,
    MAX_UF2_FILE_SIZE,
)
from suf2.errors import SUF2Error
from suf2.input.elf import read_elf
from suf2.input.intel_hex import read_intel_hex
from suf2.input.regions import Segment, check_base, check_segments
from suf2.input.uf2 import read_uf2


class _InputFormat(NamedTuple):
    limit: int
    limit_error: str
    reader: Callable[[bytes, int], list[Segment]]


def _read_bin(data: bytes, base: int) -> list[Segment]:
    check_base(base)
    if data:
        check_segments([(base, data)])
    return [(base, data)] if data else []


def _read_hex(data: bytes, _base: int) -> list[Segment]:
    return read_intel_hex(data)


def _read_elf(data: bytes, _base: int) -> list[Segment]:
    return read_elf(data)


def _read_uf2(data: bytes, _base: int) -> list[Segment]:
    return read_uf2(data)


_INPUT_FORMATS = {
    ".bin": _InputFormat(MAX_IMAGE_SIZE, "Input file exceeds the 16 MiB limit.", _read_bin),
    ".hex": _InputFormat(
        MAX_HEX_INPUT_SIZE, "Intel HEX input file exceeds 64 MiB.", _read_hex
    ),
    ".elf": _InputFormat(MAX_ELF_INPUT_SIZE, "ELF input file exceeds 64 MiB.", _read_elf),
    ".uf2": _InputFormat(MAX_UF2_FILE_SIZE, "UF2 input exceeds the 32 MiB limit.", _read_uf2),
}


def _input_format(extension: str) -> _InputFormat:
    try:
        return _INPUT_FORMATS[extension.lower()]
    except KeyError:
        raise SUF2Error("Input must be a .bin, .hex, .elf or .uf2 file") from None


def input_limit(extension: str) -> tuple[int, str]:
    input_format = _input_format(extension)
    return input_format.limit, input_format.limit_error


def read(extension: str, data: bytes, base: int) -> list[Segment]:
    input_format = _input_format(extension)
    if len(data) > input_format.limit:
        raise SUF2Error(input_format.limit_error)
    return input_format.reader(data, base)

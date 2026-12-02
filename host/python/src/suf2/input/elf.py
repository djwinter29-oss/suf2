# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import struct
from typing import NamedTuple

from suf2.input.regions import Segment
from suf2.bounds import MAX_IMAGE_SIZE

PT_LOAD = 1
ET_EXEC = 2


class _Header(NamedTuple):
    phoff: int
    phsize: int
    entries: int
    wide: bool


def read_elf(data: bytes) -> list[Segment]:
    header = _header(data)
    spans = []
    total_size = 0
    for index in range(header.entries):
        kind, address, start, size, memory = _program_header(
            data, header.phoff + index * header.phsize, header.wide)
        if kind != PT_LOAD:
            continue
        if size > memory or start + size > len(data):
            raise ValueError("Invalid ELF load segment")
        if size > MAX_IMAGE_SIZE - total_size:
            raise ValueError("ELF loadable image exceeds 16 MiB")
        total_size += size
        if size:
            spans.append((address, start, size))
    # Copy only after every segment passed the size checks.
    return [(address, data[start:start + size]) for address, start, size in spans]


def _header(data: bytes) -> _Header:
    if len(data) < 16 or data[:4] != b"\x7fELF":
        raise ValueError("Invalid ELF header")
    elf_class = data[4]
    if data[5:7] != b"\x01\x01" or elf_class not in (1, 2):
        raise ValueError("Only little-endian ELF32/ELF64 version 1 is supported")
    wide = elf_class == 2
    header_size = 64 if wide else 52
    if len(data) < header_size:
        raise ValueError("Truncated ELF header")
    if struct.unpack_from("<H", data, 16)[0] != ET_EXEC:
        raise ValueError("Only executable ELF files (ET_EXEC) are supported")
    if struct.unpack_from("<I", data, 20)[0] != 1:
        raise ValueError("Unsupported ELF version")
    if wide:
        phoff = struct.unpack_from("<Q", data, 32)[0]
        ehsize, phsize, count = struct.unpack_from("<HHH", data, 52)
    else:
        phoff = struct.unpack_from("<I", data, 28)[0]
        ehsize, phsize, count = struct.unpack_from("<HHH", data, 40)
    if ehsize != header_size or phsize != (56 if wide else 32) or count in (0, 0xFFFF):
        raise ValueError("Unsupported ELF program-header layout")
    if phoff < header_size or phoff + phsize * count > len(data):
        raise ValueError("Truncated ELF program-header table")
    return _Header(phoff, phsize, count, wide)


def _program_header(data: bytes, position: int, wide: bool) -> tuple[int, int, int, int, int]:
    """Return (type, address, file offset, file size, memory size)."""
    if wide:
        kind, _, start, _, address, size, memory, _ = struct.unpack_from("<II6Q", data, position)
    else:
        kind, start, _, address, size, memory, _, _ = struct.unpack_from("<8I", data, position)
    return kind, address, start, size, memory

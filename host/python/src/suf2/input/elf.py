# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import struct
from typing import NamedTuple

from suf2.bounds import ADDRESS_SPACE, MAX_IMAGE_SIZE
from suf2.errors import SUF2Error
from suf2.input.regions import Segment

PT_LOAD = 1
ET_EXEC = 2
IDENT_SIZE = 16
TYPE_OFFSET = 16
VERSION_OFFSET = 20
# (header size, program-header size, e_phoff offset, e_phoff format, e_ehsize offset) per ELF class.
ELF32 = (52, 32, 28, "<I", 40)
ELF64 = (64, 56, 32, "<Q", 52)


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
            raise SUF2Error("Invalid ELF load segment")
        if size and address + size > ADDRESS_SPACE:
            raise SUF2Error("ELF load segment address range exceeds 32 bits")
        if size > MAX_IMAGE_SIZE - total_size:
            raise SUF2Error("ELF loadable image exceeds 16 MiB")
        total_size += size
        if size:
            spans.append((address, start, size))
    # Copy only after every segment passed the size checks.
    return [(address, data[start:start + size]) for address, start, size in spans]


def _header(data: bytes) -> _Header:
    if len(data) < IDENT_SIZE or data[:4] != b"\x7fELF":
        raise SUF2Error("Invalid ELF header")
    elf_class = data[4]
    if data[5:7] != b"\x01\x01" or elf_class not in (1, 2):
        raise SUF2Error("Only little-endian ELF32/ELF64 version 1 is supported")
    wide = elf_class == 2
    header_size, program_size, phoff_offset, phoff_format, sizes_offset = ELF64 if wide else ELF32
    if len(data) < header_size:
        raise SUF2Error("Truncated ELF header")
    if struct.unpack_from("<H", data, TYPE_OFFSET)[0] != ET_EXEC:
        raise SUF2Error("Only executable ELF files (ET_EXEC) are supported")
    if struct.unpack_from("<I", data, VERSION_OFFSET)[0] != 1:
        raise SUF2Error("Unsupported ELF version")
    phoff = struct.unpack_from(phoff_format, data, phoff_offset)[0]
    ehsize, phsize, count = struct.unpack_from("<HHH", data, sizes_offset)
    if ehsize != header_size or phsize != program_size or count in (0, 0xFFFF):
        raise SUF2Error("Unsupported ELF program-header layout")
    if phoff < header_size or phoff + phsize * count > len(data):
        raise SUF2Error("Truncated ELF program-header table")
    return _Header(phoff, phsize, count, wide)


def _program_header(data: bytes, position: int, wide: bool) -> tuple[int, int, int, int, int]:
    """Return (type, address, file offset, file size, memory size)."""
    if wide:
        kind, _, start, _, address, size, memory, _ = struct.unpack_from("<II6Q", data, position)
    else:
        kind, start, _, address, size, memory, _, _ = struct.unpack_from("<8I", data, position)
    return kind, address, start, size, memory

# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import struct

from suf2.bounds import ADDRESS_SPACE
from suf2.input.regions import Segment
from suf2.input.uf2_format import (
    BLOCK_SIZE, END_MAGIC_OFFSET, FLAG_FAMILY_ID, MAGIC_END, MAGIC_START_0, MAGIC_START_1,
    MAX_PAYLOAD, PAYLOAD_OFFSET,
)

SUF2_FAMILY = 0x1E0424ED
# _merge packs address, file offset and size into one int: size needs 9 bits and the
# offset 26 bits, so files must stay below 64 MiB (MAX_UF2_FILE_SIZE is 32 MiB).
_SIZE_BITS = 9
_OFFSET_BITS = 26


def read_uf2(data: bytes) -> list[Segment]:
    if not data or len(data) % BLOCK_SIZE:
        raise ValueError("UF2 input must contain complete 512-byte blocks")
    count = len(data) // BLOCK_SIZE
    seen = bytearray(count)
    entries = []
    first = None
    for index in range(count):
        offset = index * BLOCK_SIZE
        (magic0, magic1, flags, address, size, number, total, metadata
         ) = struct.unpack_from("<8I", data, offset)
        (magic_end,) = struct.unpack_from("<I", data, offset + END_MAGIC_OFFSET)
        label = f"UF2 block {index}"
        if (magic0, magic1, magic_end) != (MAGIC_START_0, MAGIC_START_1, MAGIC_END):
            raise ValueError(f"{label}: invalid magic")
        if flags & FLAG_FAMILY_ID and metadata == SUF2_FAMILY:
            raise ValueError("SUF2 packages are not firmware input; "
                             "select the original BIN, HEX, ELF or ordinary UF2")
        if flags not in (0, FLAG_FAMILY_ID):
            raise ValueError(f"{label}: unsupported flags; only ordinary main-flash UF2 "
                             "without metadata extensions is supported")
        if first is None:
            first = (flags, metadata)
        elif (flags, metadata) != first:
            raise ValueError(f"{label}: inconsistent flags or family/file-size metadata")
        if total != count or number >= count:
            raise ValueError(f"{label}: inconsistent block count or out-of-range block number")
        if seen[number]:
            raise ValueError(f"{label}: duplicate block number")
        seen[number] = 1
        if (not 0 < size <= MAX_PAYLOAD or size % 4 or address % 4
                or address + size > ADDRESS_SPACE):
            raise ValueError(f"{label}: payload must be 4 to 476 bytes, with 4-byte-aligned "
                             "length/address and no address overflow")
        payload = offset + PAYLOAD_OFFSET
        if any(data[payload + size:offset + END_MAGIC_OFFSET]):
            raise ValueError(f"{label}: nonzero content padding")
        entries.append(_pack(address, payload, size))
    return _merge(data, entries)


def _pack(address: int, offset: int, size: int) -> int:
    return address << (_OFFSET_BITS + _SIZE_BITS) | offset << _SIZE_BITS | size


def _unpack(entry: int) -> tuple[int, int, int]:
    return (entry >> (_OFFSET_BITS + _SIZE_BITS),
            entry >> _SIZE_BITS & (1 << _OFFSET_BITS) - 1,
            entry & (1 << _SIZE_BITS) - 1)


def _merge(data: bytes, entries: list[int]) -> list[Segment]:
    """Join address-adjacent payloads with one copy per run; overlaps stay separate."""
    view = memoryview(data)
    segments = []
    entries.sort()
    start = end = _unpack(entries[0])[0]
    chunks: list[bytes] = []
    parts: list[bytes] = []
    for entry in entries:
        address, offset, size = _unpack(entry)
        if address != end:
            chunks.append(b"".join(parts))
            segments.append((start, b"".join(chunks)))
            start, chunks, parts = address, [], []
        parts.append(view[offset:offset + size])
        if len(parts) == 1024:
            chunks.append(b"".join(parts))
            parts = []
        end = address + size
    chunks.append(b"".join(parts))
    segments.append((start, b"".join(chunks)))
    return segments

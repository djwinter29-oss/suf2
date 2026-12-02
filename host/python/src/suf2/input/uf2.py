# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import struct
from typing import NamedTuple

from suf2.bounds import ADDRESS_SPACE
from suf2.errors import SUF2Error
from suf2.input.regions import Segment
from suf2.input.uf2_format import (
    BLOCK_SIZE,
    END_MAGIC_OFFSET,
    FLAG_FAMILY_ID,
    MAGIC_END,
    MAGIC_START_0,
    MAGIC_START_1,
    MAX_PAYLOAD,
    PAYLOAD_OFFSET,
    SUF2_FAMILY,
)


class _Block(NamedTuple):
    address: int  # target address of the payload
    offset: int  # payload position in the file
    size: int
    number: int
    total: int
    kind: tuple[int, int]  # (flags, family/file-size field), equal in every block


def read_uf2(data: bytes) -> list[Segment]:
    if not data or len(data) % BLOCK_SIZE:
        raise SUF2Error("UF2 input must contain complete 512-byte blocks")
    count = len(data) // BLOCK_SIZE
    seen = bytearray(count)
    blocks: list[_Block] = []
    for index in range(count):
        block = _read_block(data, index)
        if blocks and block.kind != blocks[0].kind:
            raise SUF2Error(f"UF2 block {index}: inconsistent flags or family/file-size metadata")
        if block.total != count or block.number >= count:
            raise SUF2Error(f"UF2 block {index}: inconsistent block count "
                             "or out-of-range block number")
        if seen[block.number]:
            raise SUF2Error(f"UF2 block {index}: duplicate block number")
        seen[block.number] = 1
        blocks.append(block)
    return _merge(data, blocks)


def _read_block(data: bytes, index: int) -> _Block:
    """Validate one block on its own and return its fields."""
    position = index * BLOCK_SIZE
    label = f"UF2 block {index}"
    magic0, magic1, flags, address, size, number, total, metadata = struct.unpack_from(
        "<8I", data, position)
    (magic_end,) = struct.unpack_from("<I", data, position + END_MAGIC_OFFSET)
    if (magic0, magic1, magic_end) != (MAGIC_START_0, MAGIC_START_1, MAGIC_END):
        raise SUF2Error(f"{label}: invalid magic")
    if flags & FLAG_FAMILY_ID and metadata == SUF2_FAMILY:
        raise SUF2Error("SUF2 packages are not firmware input; "
                         "select the original BIN, HEX, ELF or ordinary UF2")
    if flags not in (0, FLAG_FAMILY_ID):
        raise SUF2Error(f"{label}: unsupported flags; only ordinary main-flash UF2 "
                         "without metadata extensions is supported")
    if (not 0 < size <= MAX_PAYLOAD or size % 4 or address % 4
            or address + size > ADDRESS_SPACE):
        raise SUF2Error(f"{label}: payload must be 4 to 476 bytes, with 4-byte-aligned "
                         "length/address and no address overflow")
    payload = position + PAYLOAD_OFFSET
    if any(data[payload + size:position + END_MAGIC_OFFSET]):
        raise SUF2Error(f"{label}: nonzero content padding")
    return _Block(address, payload, size, number, total, (flags, metadata))


def _merge(data: bytes, blocks: list[_Block]) -> list[Segment]:
    """Join address-adjacent payloads with one copy per run; overlaps stay separate."""
    view = memoryview(data)
    segments: list[Segment] = []
    parts: list[memoryview] = []
    start = end = 0
    for block in sorted(blocks, key=lambda item: (item.address, item.offset)):
        if parts and block.address != end:
            segments.append((start, b"".join(parts)))
            parts = []
        if not parts:
            start = block.address
        parts.append(view[block.offset:block.offset + block.size])
        end = block.address + block.size
    segments.append((start, b"".join(parts)))
    return segments

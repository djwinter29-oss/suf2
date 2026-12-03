# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
from collections.abc import Iterable
from string import hexdigits
from typing import BinaryIO

from suf2.bounds import ADDRESS_SPACE, MAX_HEX_SEGMENTS, MAX_IMAGE_SIZE, MAX_REGIONS
from suf2.errors import SUF2Error
from suf2.input.regions import Segment

MAX_HEX_LINE_LENGTH = 1024


class _Ranges:
    """Address-ordered data ranges, compacted when the temporary limit is reached."""

    def __init__(self) -> None:
        self.items: list[tuple[int, bytearray]] = []

    def add(self, address: int, payload: bytes) -> None:
        if not payload:
            return
        if self.items and address == self.items[-1][0] + len(self.items[-1][1]):
            self.items[-1][1].extend(payload)
            return
        if len(self.items) >= MAX_HEX_SEGMENTS:
            self.compact()
            if len(self.items) > MAX_REGIONS:
                raise SUF2Error(
                    f"Intel HEX exceeds the Python limit of {MAX_REGIONS:,} separate data ranges"
                )
        self.items.append((address, bytearray(payload)))

    def compact(self) -> None:
        self.items.sort(key=lambda item: item[0])
        compacted: list[tuple[int, bytearray]] = []
        for address, payload in self.items:
            if compacted and address == compacted[-1][0] + len(compacted[-1][1]):
                compacted[-1][1].extend(payload)
            else:
                compacted.append((address, payload))
        self.items = compacted


def _parse_record(line: str) -> tuple[int, int, int, bytes]:
    if not line.startswith(":") or len(line) % 2 != 1:
        raise SUF2Error("Invalid Intel HEX record")
    if any(c not in hexdigits for c in line[1:]):
        raise SUF2Error("Invalid Intel HEX hexadecimal data")
    raw = bytes.fromhex(line[1:])
    if len(raw) < 5 or len(raw) != raw[0] + 5 or sum(raw) % 256:
        raise SUF2Error("Invalid Intel HEX length or checksum")
    return raw[0], int.from_bytes(raw[1:3], "big"), raw[3], raw[4:-1]


def read_intel_hex(data: bytes) -> list[Segment]:
    return _read_lines(_iter_byte_lines(data))


def read_intel_hex_stream(source: BinaryIO, maximum_bytes: int) -> list[Segment]:
    """Parse an ASCII Intel HEX file incrementally, enforcing its byte limit."""
    return _read_lines(_iter_stream_lines(source, maximum_bytes))


def _read_lines(lines: Iterable[str]) -> list[Segment]:
    ranges = _Ranges()
    offset = 0
    segmented = False
    ended = False
    start_types = set()
    loaded = 0

    for line in lines:
        if not line.strip():
            continue
        if ended:
            raise SUF2Error("Intel HEX data follows the end-of-file record")
        count, address, kind, payload = _parse_record(line)
        if kind == 0:
            loaded += count
            if loaded > MAX_IMAGE_SIZE:
                raise SUF2Error("Loaded image exceeds 16 MiB")
            leading = min(count, 0x10000 - address) if segmented else count
            if offset + address + leading > ADDRESS_SPACE:
                raise SUF2Error("Intel HEX data overflows the 32-bit address range")
            if leading:
                ranges.add(offset + address, payload[:leading])
            if leading < count:
                ranges.add(offset, payload[leading:])
        elif kind == 1:
            if count != 0 or address != 0:
                raise SUF2Error("Invalid Intel HEX end-of-file record")
            ended = True
        elif kind in (2, 4):
            if count != 2 or address != 0:
                raise SUF2Error("Invalid Intel HEX extended-address record")
            offset = int.from_bytes(payload, "big") << (4 if kind == 2 else 16)
            segmented = kind == 2
        elif kind in (3, 5):
            if count != 4 or address != 0:
                raise SUF2Error("Invalid Intel HEX entry-point record")
            if kind in start_types:
                raise SUF2Error(f"Duplicate Intel HEX type {kind} entry-point record")
            start_types.add(kind)
        else:
            raise SUF2Error("Unsupported Intel HEX record type")
    if not ended:
        raise SUF2Error("Intel HEX end-of-file record is missing")
    ranges.compact()
    return [(address, bytes(payload)) for address, payload in ranges.items]


def _iter_byte_lines(data: bytes) -> Iterable[str]:
    offset = 0
    while offset < len(data):
        start = offset
        while offset < len(data) and data[offset] not in (10, 13):
            offset += 1
            if offset - start > MAX_HEX_LINE_LENGTH:
                raise SUF2Error("Intel HEX line is too long")
        yield _decode_line(data[start:offset])
        if offset < len(data):
            newline = data[offset]
            offset += 1
            if newline == 13 and offset < len(data) and data[offset] == 10:
                offset += 1


def _iter_stream_lines(source: BinaryIO, maximum_bytes: int) -> Iterable[str]:
    line = bytearray()
    total = 0
    skip_line_feed = False
    while True:
        chunk = source.read(min(4096, maximum_bytes - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > maximum_bytes:
            raise SUF2Error("Intel HEX input file exceeds 64 MiB.")
        for value in chunk:
            if skip_line_feed:
                skip_line_feed = False
                if value == 10:
                    continue
            if value in (10, 13):
                yield _decode_line(line)
                line.clear()
                skip_line_feed = value == 13
            else:
                line.append(value)
                if len(line) > MAX_HEX_LINE_LENGTH:
                    raise SUF2Error("Intel HEX line is too long")
    if line:
        yield _decode_line(line)


def _decode_line(line: bytes | bytearray) -> str:
    try:
        return line.decode("ascii")
    except UnicodeDecodeError:
        raise SUF2Error("Intel HEX input must be ASCII text") from None

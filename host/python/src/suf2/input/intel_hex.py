# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
from io import StringIO
from string import hexdigits

from suf2.bounds import ADDRESS_SPACE, MAX_HEX_SEGMENTS, MAX_IMAGE_SIZE, MAX_REGIONS
from suf2.errors import SUF2Error
from suf2.input.regions import Segment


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
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise SUF2Error("Intel HEX input must be ASCII text") from None
    ranges = _Ranges()
    offset = 0
    segmented = False
    ended = False
    start_types = set()
    loaded = 0

    for line in StringIO(text, newline=None):
        line = line.rstrip("\n")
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

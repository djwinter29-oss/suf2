#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Convert a 32-bit little-endian ELF (or a raw binary at a base) into bin, hex or UF2.

Loadable segments are placed at their physical (load) addresses. Gaps inside the
image are filled with 0xff. This is for loader images programmed by SWD or copied
to a UF2 bootloader; signed application packages come from the SUF2 packers.
"""
import argparse
import struct
import sys
from pathlib import Path

UF2_MAGIC = (0x0A324655, 0x9E5D5157, 0x0AB16F30)
UF2_FAMILY_FLAG = 0x2000
UF2_PAYLOAD = 256


def load_segments(data: bytes) -> list[tuple[int, bytes]]:
    if data[:4] != b"\x7fELF" or data[4] != 1 or data[5] != 1:
        raise SystemExit("error: expected a 32-bit little-endian ELF")
    phoff, = struct.unpack_from("<I", data, 28)
    phentsize, phnum = struct.unpack_from("<HH", data, 42)
    segments = []
    for index in range(phnum):
        p_type, p_offset, _vaddr, p_paddr, p_filesz, _memsz, _flags, _align = struct.unpack_from(
            "<8I", data, phoff + index * phentsize)
        if p_type == 1 and p_filesz:
            segments.append((p_paddr, data[p_offset:p_offset + p_filesz]))
    if not segments:
        raise SystemExit("error: the ELF has no loadable data")
    segments.sort()
    for (a_addr, a_data), (b_addr, _) in zip(segments, segments[1:]):
        if a_addr + len(a_data) > b_addr:
            raise SystemExit("error: overlapping loadable segments")
    return segments


def flatten(segments: list[tuple[int, bytes]]) -> tuple[int, bytes]:
    base = segments[0][0]
    image = bytearray()
    for addr, payload in segments:
        image.extend(b"\xff" * (addr - base - len(image)))
        image.extend(payload)
    return base, bytes(image)


def to_uf2(base: int, image: bytes, family: int) -> bytes:
    blocks = [(base + off, image[off:off + UF2_PAYLOAD]) for off in range(0, len(image), UF2_PAYLOAD)]
    out = bytearray()
    for number, (addr, chunk) in enumerate(blocks):
        header = struct.pack("<8I", UF2_MAGIC[0], UF2_MAGIC[1], UF2_FAMILY_FLAG, addr,
                             UF2_PAYLOAD, number, len(blocks), family)
        payload = chunk.ljust(476, b"\0")
        out += header + payload + struct.pack("<I", UF2_MAGIC[2])
    return bytes(out)


def to_hex(base: int, image: bytes) -> bytes:
    if base % 16:
        raise SystemExit("error: HEX output needs a 16-byte aligned base")
    def record(addr: int, kind: int, data: bytes) -> str:
        body = bytes([len(data), addr >> 8 & 0xFF, addr & 0xFF, kind]) + data
        return ":" + (body + bytes([-sum(body) & 0xFF])).hex().upper() + "\n"

    lines = []
    upper = None
    for off in range(0, len(image), 16):
        addr = base + off
        if addr >> 16 != upper:
            upper = addr >> 16
            lines.append(record(0, 4, upper.to_bytes(2, "big")))
        lines.append(record(addr & 0xFFFF, 0, image[off:off + 16]))
    lines.append(record(0, 1, b""))
    return "".join(lines).encode()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="ELF, or a raw binary with --raw-base")
    parser.add_argument("output", type=Path)
    parser.add_argument("--format", choices=("bin", "hex", "uf2"), required=True)
    parser.add_argument("--raw-base", type=lambda v: int(v, 0), help="treat the input as a raw binary at this address")
    parser.add_argument("--family", type=lambda v: int(v, 0), help="UF2 family ID")
    args = parser.parse_args()
    if args.format == "uf2" and args.family is None:
        parser.error("--family is required for uf2")
    if args.raw_base is not None:
        base, image = args.raw_base, args.input.read_bytes()
    else:
        base, image = flatten(load_segments(args.input.read_bytes()))
    if args.format == "uf2":
        out = to_uf2(base, image, args.family)
    elif args.format == "hex":
        out = to_hex(base, image)
    else:
        out = image
    args.output.write_bytes(out)
    print(f"{args.output}: {len(image)} bytes at {base:#010x}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

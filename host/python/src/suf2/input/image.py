from pathlib import Path

from . import read as read_input

MAX_SIZE = 16 * 1024 * 1024
MAX_REGIONS = 1_024


def normalize(segments: list[tuple[int, bytes]]) -> list[tuple[int, bytes]]:
    if not segments:
        raise ValueError("Firmware image must be nonempty")
    total = 0
    for address, payload in segments:
        if not isinstance(address, int) or isinstance(address, bool) or not 0 <= address <= 0xFFFFFFFF:
            raise ValueError("Firmware address must be an unsigned 32-bit address")
        if not payload:
            raise ValueError("Firmware regions must be nonempty")
        if address + len(payload) > 0x100000000:
            raise ValueError("Firmware address range exceeds 32 bits")
        total += len(payload)
    if total > MAX_SIZE:
        raise ValueError("Image must be nonempty and at most 16 MiB")
    regions = []
    start = 0
    content = bytearray()
    for address, payload in sorted(segments, key=lambda segment: segment[0]):
        if content and address < start + len(content):
            raise ValueError("Overlapping firmware segments are not supported")
        if content and address != start + len(content):
            regions.append((start, bytes(content)))
            if len(regions) >= MAX_REGIONS:
                raise ValueError(f"Image exceeds the Python packer's {MAX_REGIONS:,}-region limit")
            content.clear()
        if not content:
            start = address
        content.extend(payload)
    regions.append((start, bytes(content)))
    return regions


def assemble(segments: list[tuple[int, bytes]], base: int,
             end: int | None = None, fill: int | None = None) -> list[tuple[int, bytes]]:
    if not 0 <= base <= 0xFFFFFFFF:
        raise ValueError("Execution base must be an unsigned 32-bit address")
    if (end is None) != (fill is None):
        raise ValueError("Gap filling requires both --end and --fill")
    if fill is not None and not 0 <= fill <= 255:
        raise ValueError("Fill must be a byte (0..255)")
    regions = normalize(segments)
    if regions[0][0] != base:
        raise ValueError("Execution base must match the lowest loaded address")
    if end is None or fill is None:
        return regions
    if end < regions[-1][0] + len(regions[-1][1]) or end > 0x100000000:
        raise ValueError("Image range must include every loaded byte without overflow")
    length = end - base
    if not 0 < length <= MAX_SIZE:
        raise ValueError("Image must be nonempty and at most 16 MiB")
    result = bytearray([fill]) * length
    for address, payload in regions:
        start = address - base
        result[start:start + len(payload)] = payload
    return [(base, bytes(result))]


def load(path: Path, base: int, end: int | None = None,
         fill: int | None = None) -> list[tuple[int, bytes]]:
    with path.open("rb") as source:
        data = source.read(MAX_SIZE + 1)
    if len(data) > MAX_SIZE:
        raise ValueError("Input file exceeds the 16 MiB limit")
    segments = read_input(path.suffix, data, base)
    return assemble(segments, base, end, fill)

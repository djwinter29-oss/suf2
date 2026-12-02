from pathlib import Path

from . import read as read_input
from ..limits import MAX_IMAGE_SIZE as MAX_SIZE, MAX_REGIONS


def check_segments(segments: list[tuple[int, bytes]]) -> None:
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


def normalize(segments: list[tuple[int, bytes]]) -> list[tuple[int, bytes]]:
    check_segments(segments)
    ordered = sorted(segments, key=lambda segment: segment[0])
    regions = []
    group = [ordered[0]]
    for segment in ordered[1:]:
        previous_end = group[-1][0] + len(group[-1][1])
        if segment[0] < previous_end:
            raise ValueError("Overlapping firmware segments are not supported")
        if segment[0] == previous_end:
            group.append(segment)
            continue
        regions.append(_merge(group))
        if len(regions) >= MAX_REGIONS:
            raise ValueError(f"Image exceeds the Python packer's {MAX_REGIONS:,}-region limit")
        group = [segment]
    regions.append(_merge(group))
    return regions


def _merge(group: list[tuple[int, bytes]]) -> tuple[int, bytes]:
    address, payload = group[0]
    if len(group) == 1 and isinstance(payload, bytes):
        return address, payload
    return address, b"".join(payload for _, payload in group)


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
    # UF2 carries at most 256 payload bytes per 512-byte block in practice.
    limit = 2 * MAX_SIZE if path.suffix.lower() == ".uf2" else MAX_SIZE
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"Input file exceeds the {limit // (1 << 20)} MiB limit")
    segments = read_input(path.suffix, data, base)
    return assemble(segments, base, end, fill)

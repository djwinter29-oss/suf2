from typing import NamedTuple

from suf2.limits import MAX_IMAGE_SIZE as MAX_SIZE, MAX_REGIONS
from suf2.validation import UINT32_MAX


class Region(NamedTuple):
    address: int
    data: bytes


def check_segments(segments: list[tuple[int, bytes]]) -> None:
    if not segments:
        raise ValueError("Firmware image must be nonempty")
    total = 0
    for address, payload in segments:
        if not isinstance(address, int) or isinstance(address, bool) or not 0 <= address <= UINT32_MAX:
            raise ValueError("Firmware address must be an unsigned 32-bit address")
        if not payload:
            raise ValueError("Firmware regions must be nonempty")
        if address + len(payload) > 0x100000000:
            raise ValueError("Firmware address range exceeds 32 bits")
        total += len(payload)
    if total > MAX_SIZE:
        raise ValueError("Image must be nonempty and at most 16 MiB")


def normalize(segments: list[tuple[int, bytes]]) -> list[Region]:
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


def _merge(group: list[tuple[int, bytes]]) -> Region:
    address, payload = group[0]
    if len(group) == 1 and isinstance(payload, bytes):
        return Region(address, payload)
    return Region(address, b"".join(payload for _, payload in group))


def assemble(segments: list[tuple[int, bytes]], base: int,
             end: int | None = None, fill: int | None = None) -> list[Region]:
    if not 0 <= base <= UINT32_MAX:
        raise ValueError("Execution base must be an unsigned 32-bit address")
    if (end is None) != (fill is None):
        raise ValueError("Gap filling requires both --end and --fill")
    if fill is not None and not 0 <= fill <= 255:
        raise ValueError("Fill must be a byte (0..255)")
    regions = normalize(segments)
    if regions[0].address != base:
        raise ValueError("Execution base must match the lowest loaded address")
    if end is None or fill is None:
        return regions
    if end < regions[-1].address + len(regions[-1].data) or end > 0x100000000:
        raise ValueError("Image range must include every loaded byte without overflow")
    length = end - base
    if not 0 < length <= MAX_SIZE:
        raise ValueError("Image must be nonempty and at most 16 MiB")
    result = bytearray([fill]) * length
    for address, payload in regions:
        start = address - base
        result[start:start + len(payload)] = payload
    return [Region(base, bytes(result))]


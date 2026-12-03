# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
from collections.abc import Sequence
from typing import NamedTuple

from suf2.bounds import ADDRESS_SPACE, MAX_IMAGE_SIZE, MAX_REGIONS, UINT32_MAX
from suf2.errors import SUF2Error


class Region(NamedTuple):
    address: int
    data: bytes


# Raw reader output (unchecked, any order); ``normalize`` turns segments into validated Regions.
Segment = tuple[int, bytes]


def check_base(base: int) -> None:
    if (not isinstance(base, int) or isinstance(base, bool)
            or not 0 <= base <= UINT32_MAX):
        raise SUF2Error("Execution base must be an unsigned 32-bit address")


def check_segments(segments: Sequence[Segment]) -> None:
    if not segments:
        raise SUF2Error("Firmware image must be nonempty")
    total = 0
    for address, payload in segments:
        if not isinstance(address, int) or isinstance(address, bool) or not 0 <= address <= UINT32_MAX:
            raise SUF2Error("Firmware address must be an unsigned 32-bit address")
        if not isinstance(payload, bytes):
            raise SUF2Error("Firmware regions must be byte strings")
        if not payload:
            raise SUF2Error("Firmware regions must be nonempty")
        if address + len(payload) > ADDRESS_SPACE:
            raise SUF2Error("Firmware address range exceeds 32 bits")
        total += len(payload)
    if total > MAX_IMAGE_SIZE:
        raise SUF2Error("Image exceeds 16 MiB")


def check_regions(regions: list[Region]) -> None:
    """Validate regions that should already be ordered, non-overlapping and non-adjacent."""
    if len(regions) > MAX_REGIONS:
        raise SUF2Error(f"Image exceeds the Python packer's {MAX_REGIONS:,}-region limit")
    check_segments(regions)
    previous_end = None
    for address, content in regions:
        if previous_end is not None and address <= previous_end:
            raise SUF2Error("Firmware regions must be ordered, non-overlapping and non-adjacent")
        previous_end = address + len(content)


def normalize(segments: Sequence[Segment]) -> list[Region]:
    check_segments(segments)
    ordered = sorted(segments, key=lambda segment: segment[0])
    regions = []
    group = [ordered[0]]
    for segment in ordered[1:]:
        previous_end = group[-1][0] + len(group[-1][1])
        if segment[0] < previous_end:
            raise SUF2Error("Overlapping firmware segments are not supported")
        if segment[0] == previous_end:
            group.append(segment)
            continue
        regions.append(_merge(group))
        if len(regions) >= MAX_REGIONS:
            raise SUF2Error(f"Image exceeds the Python packer's {MAX_REGIONS:,}-region limit")
        group = [segment]
    regions.append(_merge(group))
    return regions


def _merge(group: list[Segment]) -> Region:
    address, payload = group[0]
    if len(group) == 1 and isinstance(payload, bytes):
        return Region(address, payload)
    return Region(address, b"".join(payload for _, payload in group))


def assemble(segments: Sequence[Segment], base: int,
             end: int | None = None, fill: int | None = None) -> list[Region]:
    """Normalize segments and optionally fill gaps up to ``end``.

    The CLI validates these options first; the checks here protect direct callers.
    """
    check_base(base)
    if (end is None) != (fill is None):
        raise SUF2Error("Gap filling requires both --end and --fill")
    if end is not None and (
            not isinstance(end, int) or isinstance(end, bool)
            or not 0 <= end <= ADDRESS_SPACE):
        raise SUF2Error("Image end must be an exclusive address from 0 to 0x100000000")
    if (fill is not None and (
            not isinstance(fill, int) or isinstance(fill, bool)
            or not 0 <= fill <= 255)):
        raise SUF2Error("Fill must be a byte (0..255)")
    regions = normalize(segments)
    if regions[0].address != base:
        raise SUF2Error("Execution base must match the lowest loaded address")
    if end is None or fill is None:
        return regions
    if end < regions[-1].address + len(regions[-1].data) or end > ADDRESS_SPACE:
        raise SUF2Error("Image range must include every loaded byte without overflow")
    length = end - base
    if not 0 < length <= MAX_IMAGE_SIZE:
        raise SUF2Error("Image range must be nonempty and at most 16 MiB")
    result = bytearray([fill]) * length
    for region in regions:
        start = region.address - base
        result[start:start + len(region.data)] = region.data
    return [Region(base, bytes(result))]


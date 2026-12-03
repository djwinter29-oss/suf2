# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
from pathlib import Path

from suf2.errors import SUF2Error
from suf2.input.dispatch import input_limit, read
from suf2.input.intel_hex import read_intel_hex_stream
from suf2.input.regions import Region, assemble


def load(path: Path, base: int, end: int | None = None,
         fill: int | None = None) -> list[Region]:
    extension = path.suffix.lower()
    limit, error = input_limit(extension)
    with path.open("rb") as source:
        if source.seek(0, 2) > limit:
            raise SUF2Error(error)
        source.seek(0)
        if extension == ".hex":
            segments = read_intel_hex_stream(source, limit)
        else:
            data = source.read(limit + 1)
            if len(data) > limit:
                raise SUF2Error(error)
            segments = read(extension, data, base)
    return assemble(segments, base, end, fill)

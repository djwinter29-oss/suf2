# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
from pathlib import Path

from suf2.bounds import (
    MAX_ELF_INPUT_SIZE,
    MAX_HEX_INPUT_SIZE,
    MAX_IMAGE_SIZE,
    MAX_UF2_FILE_SIZE,
)
from suf2.errors import SUF2Error
from suf2.input.detect import read
from suf2.input.regions import Region, assemble


def load(path: Path, base: int, end: int | None = None,
         fill: int | None = None) -> list[Region]:
    extension = path.suffix.lower()
    limit, error = {
        ".hex": (MAX_HEX_INPUT_SIZE, "Intel HEX input file exceeds 64 MiB."),
        ".elf": (MAX_ELF_INPUT_SIZE, "ELF input file exceeds 64 MiB."),
        ".uf2": (MAX_UF2_FILE_SIZE, "UF2 input exceeds the 32 MiB limit."),
    }.get(extension, (MAX_IMAGE_SIZE, "Input file exceeds the 16 MiB limit."))
    with path.open("rb") as source:
        if source.seek(0, 2) > limit:
            raise SUF2Error(error)
        source.seek(0)
        data = source.read(limit + 1)
    if len(data) > limit:
        raise SUF2Error(error)
    return assemble(read(extension, data, base), base, end, fill)

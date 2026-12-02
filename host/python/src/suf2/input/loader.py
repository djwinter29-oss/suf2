# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
from pathlib import Path

from suf2.bounds import MAX_IMAGE_SIZE, MAX_UF2_FILE_SIZE
from suf2.errors import SUF2Error
from suf2.input.detect import read
from suf2.input.regions import Region, assemble


def load(path: Path, base: int, end: int | None = None,
         fill: int | None = None) -> list[Region]:
    limit = MAX_UF2_FILE_SIZE if path.suffix.lower() == ".uf2" else MAX_IMAGE_SIZE
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise SUF2Error(f"Input file exceeds the {limit // (1 << 20)} MiB limit")
    return assemble(read(path.suffix, data, base), base, end, fill)

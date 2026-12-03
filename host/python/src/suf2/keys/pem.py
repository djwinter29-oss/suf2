# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
from pathlib import Path

from suf2.bounds import MAX_PEM_SIZE
from suf2.errors import SUF2Error


def read_pem(path: Path) -> bytes:
    """Read a small key file, rejecting files over the shared PEM size limit."""
    with path.open("rb") as source:
        data = source.read(MAX_PEM_SIZE + 1)
    if len(data) > MAX_PEM_SIZE:
        raise SUF2Error(f"PEM file exceeds the {MAX_PEM_SIZE // 1024} KiB limit")
    return data

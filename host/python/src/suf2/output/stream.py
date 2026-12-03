# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
from typing import BinaryIO


def write_all(stream: BinaryIO, data: bytes | bytearray | memoryview) -> None:
    """Write all bytes, retrying valid short writes and rejecting stalled streams."""
    view = data if isinstance(data, memoryview) else memoryview(data)
    if not view.c_contiguous:
        view = memoryview(view.tobytes())
    if view.format != "B" or view.ndim != 1:
        view = view.cast("B")
    offset = 0
    while offset < len(view):
        written = stream.write(view if offset == 0 else view[offset:])
        if written is None or written <= 0 or written > len(view) - offset:
            raise OSError("Binary stream failed to make valid write progress")
        offset += written

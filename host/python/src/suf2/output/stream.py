# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
from typing import BinaryIO


def write_all(stream: BinaryIO, data: bytes) -> None:
    """Write all bytes, retrying valid short writes and rejecting stalled streams."""
    offset = 0
    while offset < len(data):
        written = stream.write(data[offset:])
        if written is None or written <= 0 or written > len(data) - offset:
            raise OSError("Binary stream failed to make valid write progress")
        offset += written

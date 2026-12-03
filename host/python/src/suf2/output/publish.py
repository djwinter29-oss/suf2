# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import os
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import BinaryIO

from suf2.output.stream import write_all


def publish_exclusive(path: Path, data: bytes) -> None:
    """Create ``path`` with ``data`` all-or-nothing; never replace an existing file."""
    def write(stream: BinaryIO) -> None:
        write_all(stream, data)

    publish_exclusive_from(path, write)


def publish_exclusive_from(path: Path, writer: Callable[[BinaryIO], None]) -> None:
    """Publish data written to a private staging file using an atomic, no-replace link."""
    descriptor, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    temporary = Path(name)
    published = False
    try:
        with os.fdopen(descriptor, "wb") as stream:
            writer(stream)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError:
            raise
        except OSError as error:
            reason = _error_reason(error)
            raise OSError(
                error.errno,
                f"Cannot atomically publish output; hard links are required: {reason}",
            ) from error
        published = True
        try:
            _sync_directory(path.parent)
        except OSError as error:
            reason = _error_reason(error)
            raise OSError(
                error.errno,
                f"Output was published, but directory durability could not be confirmed: {reason}",
            ) from error
    except BaseException as cause:
        try:
            temporary.unlink(missing_ok=True)
        except OSError as cleanup_error:
            reason = _error_reason(cleanup_error)
            state = "published output exists" if published else "output was not published"
            raise OSError(
                cleanup_error.errno,
                f"{cause}; {state}, but cannot remove incomplete file "
                f"'{temporary}': {reason}",
            ) from cause
        raise
    else:
        try:
            temporary.unlink(missing_ok=True)
        except OSError as error:
            reason = _error_reason(error)
            state = "Output was published" if published else "Output was not published"
            raise OSError(
                error.errno,
                f"{state}, but cannot remove incomplete file '{temporary}': {reason}",
            ) from error


def _error_reason(error: OSError) -> str:
    return error.strerror or str(error) or type(error).__name__


def _sync_directory(directory: Path) -> None:
    """Make the new directory entry durable where the platform allows it."""
    if os.name != "posix":
        return
    descriptor = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)

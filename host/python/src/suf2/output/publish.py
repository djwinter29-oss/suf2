# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import os
import tempfile
from pathlib import Path

from suf2.fsutil import remove_incomplete


def _umask() -> int:
    mask = os.umask(0)
    os.umask(mask)
    return mask


def publish_exclusive(path: Path, data: bytes) -> None:
    """Create ``path`` with ``data`` all-or-nothing; never replace an existing file."""
    descriptor, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            if os.name == "posix":
                os.fchmod(stream.fileno(), 0o666 & ~_umask())
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError:
            raise
        except OSError:
            # Some removable or network file systems have no hard links.
            _write_exclusive(path, data)
        _sync_directory(path.parent)
    except OSError as error:
        remove_incomplete([temporary], error)
        raise
    remove_incomplete([temporary])


def _write_exclusive(path: Path, data: bytes) -> None:
    with path.open("xb") as stream:
        try:
            stream.write(data)
        except OSError as error:
            remove_incomplete([path], error)
            raise


def _sync_directory(directory: Path) -> None:
    """Make the new directory entry durable where the platform allows it."""
    if os.name != "posix":
        return
    descriptor = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)

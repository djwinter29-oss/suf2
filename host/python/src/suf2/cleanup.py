# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
from pathlib import Path


def remove_incomplete(paths: list[Path], cause: OSError | None = None) -> None:
    """Delete leftovers of a failed write; if that fails too, raise one OSError naming them."""
    failures = []
    for path in paths:
        try:
            path.unlink(missing_ok=True)
        except OSError as error:
            failures.append(f"cannot remove incomplete file '{path}': {error}")
    if not failures:
        return
    if cause is not None:
        failures.insert(0, cause.strerror or type(cause).__name__)
    raise OSError(cause.errno if cause is not None else None, "; ".join(failures)) from cause

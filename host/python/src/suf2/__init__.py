# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Host-side tooling for the draft SUF2 format."""

from importlib import metadata as _metadata

try:
    __version__ = _metadata.version("suf2")
except _metadata.PackageNotFoundError:
    # Source-only checkouts have no installed distribution metadata.
    __version__ = "0.0.0.dev0"

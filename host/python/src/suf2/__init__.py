# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Host-side tooling for the SUF2 format."""

from importlib import metadata as _metadata

from suf2.errors import SUF2Error
from suf2.input import read
from suf2.input.loader import load
from suf2.keys import generate_keys, load_master_key, load_signing_key, read_pem
from suf2.output import pack, pack_to
from suf2.output.publish import publish_exclusive

try:
    __version__ = _metadata.version("suf2")
except _metadata.PackageNotFoundError:
    # Source-only checkouts have no installed distribution metadata.
    __version__ = "0.0.0.dev0"

__all__ = [
    "SUF2Error", "__version__", "generate_keys", "load", "load_master_key", "load_signing_key",
    "pack", "pack_to", "publish_exclusive", "read", "read_pem",
]

# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Error type raised for invalid input, keys, options or packages."""


class SUF2Error(ValueError):
    """A SUF2 failure with a user-facing message; also a ``ValueError``."""

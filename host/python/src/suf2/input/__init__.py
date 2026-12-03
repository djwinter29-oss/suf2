# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Firmware image input: format readers, regions and file loading."""

from suf2.input.dispatch import read
from suf2.input.elf import read_elf
from suf2.input.intel_hex import read_intel_hex
from suf2.input.uf2 import read_uf2

__all__ = ["read", "read_elf", "read_intel_hex", "read_uf2"]

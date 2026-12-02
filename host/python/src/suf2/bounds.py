# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Shared field bounds, implementation limits, option types and validators."""

from typing import Literal, get_args

from suf2.errors import SUF2Error

EncryptionMode = Literal["none", "firmware", "all"]
ENCRYPTION_MODES = get_args(EncryptionMode)
KeyKind = Literal["all", "signing", "master"]
KEY_KINDS = get_args(KeyKind)

UINT32_MAX = 0xFFFFFFFF
UINT64_MAX = 0xFFFFFFFFFFFFFFFF
ADDRESS_SPACE = 1 << 32
PRODUCT_LENGTH = 12
CREATOR_LENGTH = 16
MASTER_KEY_SIZE = 32

# Implementation limits of this packer, not format limits.
MAX_IMAGE_SIZE = 16 * 1024 * 1024
MAX_HEX_INPUT_SIZE = 64 * 1024 * 1024
MAX_ELF_INPUT_SIZE = 64 * 1024 * 1024
MAX_REGIONS = 1_024
MAX_HEX_SEGMENTS = 16_384
MAX_UF2_FILE_SIZE = 2 * MAX_IMAGE_SIZE
MAX_PEM_SIZE = 16 * 1024


def is_master_key(value: object) -> bool:
    return isinstance(value, bytes) and len(value) == MASTER_KEY_SIZE and any(value)


def uint(value: object, bits: int, name: str, *, nonzero: bool = False) -> int:
    if (not isinstance(value, int) or isinstance(value, bool)
            or not int(nonzero) <= value < 1 << bits):
        raise SUF2Error(f"{name} must be {'a nonzero' if nonzero else 'an'} unsigned {bits}-bit integer")
    return value


def text_field(value: str, length: int, name: str, *, terminated: bool = False) -> bytes:
    limit = length - int(terminated)
    if (not isinstance(value, str) or len(value) > limit
            or any(not 0x20 <= ord(character) <= 0x7E for character in value)):
        raise SUF2Error(f"{name} must contain at most {limit} printable ASCII characters")
    return value.encode("ascii").ljust(length, b"\0")

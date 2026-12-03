# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import os
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from io import BytesIO
from typing import BinaryIO

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from suf2.bounds import ENCRYPTION_MODES, UINT32_MAX, EncryptionMode, is_master_key, uint
from suf2.errors import SUF2Error
from suf2.input.regions import Region, check_regions
from suf2.output.manifest import (
    MANIFEST_FIXED_SIZE,
    MANIFEST_MAGIC,
    MANIFEST_REGION_COUNT_OFFSET,
    MANIFEST_REGION_SIZE,
)
from suf2.output.stream import write_all
from suf2.uf2_format import (
    BLOCK_SIZE,
    END_MAGIC_OFFSET,
    MAGIC_END,
    MAGIC_START_1,
    SUF2_MAGIC_START,
)

OUTER_FLAGS = 0x2001
MANIFEST_CHUNK = 432
IMAGE_CHUNK = 256
MANIFEST_FLAGS = 10
IMAGE_FLAGS = 8
ENCRYPTED_FLAG = 1

# Block layout: header, then salt and tag for encrypted blocks, then the payload.
HEADER_SIZE = 44
SALT_SIZE = 16
TAG_SIZE = 16
SALT_OFFSET = HEADER_SIZE
TAG_OFFSET = SALT_OFFSET + SALT_SIZE
PAYLOAD_OFFSET = TAG_OFFSET + TAG_SIZE

AEAD_INFO = b"SUF2-PACKAGE-AEAD-v1"
AAD_PREFIX = b"SUF2-PACKAGE-BLOCK-AEAD\0"
_EMPTY_BLOCK = bytes(BLOCK_SIZE)


def validate_encryption(encrypt: EncryptionMode, master_key: bytes | None,
                        master_key_id: int | None) -> int:
    if encrypt not in ENCRYPTION_MODES:
        raise SUF2Error("Encryption must be none, firmware or all")
    if encrypt == "none":
        if master_key is not None or master_key_id is not None:
            raise SUF2Error("Master-key options require encryption")
        return 0
    if not is_master_key(master_key):
        raise SUF2Error("Encryption requires a nonzero 32-byte master key")
    return uint(master_key_id, 32, "Master-key ID", nonzero=True)


@dataclass(frozen=True)
class _Sealer:
    aead: AESGCM
    salt: bytes

    @classmethod
    def create(cls, master_key: bytes) -> "_Sealer":
        salt = os.urandom(SALT_SIZE)
        package_key = HKDF(hashes.SHA256(), 32, salt, AEAD_INFO).derive(master_key)
        return cls(AESGCM(package_key), salt)

    def seal(self, number: int, content: memoryview, aad: bytes) -> tuple[bytes, bytes]:
        # Nonce: little-endian block number plus 8 zero bytes; the key is unique per package.
        sealed = self.aead.encrypt(struct.pack("<I", number) + bytes(8), bytes(content), aad)
        return sealed[:-TAG_SIZE], sealed[-TAG_SIZE:]


@dataclass(frozen=True)
class _Package:
    family: int
    count: int
    encrypt: EncryptionMode
    key_id: int
    sealer: _Sealer | None


def encode_package(manifest: bytes, regions: list[Region], *, family: int,
                   encrypt: EncryptionMode, master_key: bytes | None,
                   master_key_id: int | None) -> bytes:
    """Encode a signed manifest and its sorted, non-adjacent regions as SUF2 blocks.

    Callers pass regions from ``normalize``; the checks here are defensive.
    """
    result = BytesIO()
    encode_package_to(
        result, manifest, regions, family=family, encrypt=encrypt,
        master_key=master_key, master_key_id=master_key_id,
    )
    return result.getvalue()


def encode_package_to(stream: BinaryIO, manifest: bytes, regions: list[Region], *, family: int,
                      encrypt: EncryptionMode, master_key: bytes | None,
                      master_key_id: int | None) -> None:
    """Encode blocks directly to a binary stream without allocating the complete package."""
    if not regions or len(regions) != _manifest_region_count(manifest):
        raise SUF2Error("Manifest region count does not match the firmware image")
    check_regions(regions)
    family = uint(family, 32, "Family")
    key_id = validate_encryption(encrypt, master_key, master_key_id)
    count = _block_count(manifest, regions)
    package = _Package(family, count, encrypt, key_id,
                       _Sealer.create(master_key) if master_key is not None else None)
    block = bytearray(BLOCK_SIZE)
    block_view = memoryview(block)
    for number, (flags, target, content) in enumerate(_chunks(manifest, regions)):
        block[:] = _EMPTY_BLOCK
        _write_block(block_view, package, number, flags, target, content)
        write_all(stream, block_view)


def _manifest_region_count(manifest: bytes) -> int:
    minimum = MANIFEST_FIXED_SIZE + MANIFEST_REGION_SIZE
    if (not isinstance(manifest, bytes) or len(manifest) < minimum
            or manifest[:4] != MANIFEST_MAGIC
            or (len(manifest) - MANIFEST_FIXED_SIZE) % MANIFEST_REGION_SIZE):
        raise SUF2Error("A complete serialized SUF2 region manifest is required")
    count: int = struct.unpack_from("<I", manifest, MANIFEST_REGION_COUNT_OFFSET)[0]
    if count != (len(manifest) - MANIFEST_FIXED_SIZE) // MANIFEST_REGION_SIZE:
        raise SUF2Error("A complete serialized SUF2 region manifest is required")
    return count


def _ceil_div(value: int, divisor: int) -> int:
    return -(-value // divisor)


def _block_count(manifest: bytes, regions: list[Region]) -> int:
    count = (_ceil_div(len(manifest), MANIFEST_CHUNK)
             + sum(_ceil_div(len(region.data), IMAGE_CHUNK) for region in regions))
    if count > UINT32_MAX:
        raise SUF2Error("Package block count exceeds the 32-bit limit")
    return count


def _chunks(manifest: bytes, regions: list[Region]) -> Iterator[tuple[int, int, memoryview]]:
    manifest_view = memoryview(manifest)
    for offset in range(0, len(manifest), MANIFEST_CHUNK):
        yield MANIFEST_FLAGS, offset, manifest_view[offset:offset + MANIFEST_CHUNK]
    for region in regions:
        data = memoryview(region.data)
        for offset in range(0, len(region.data), IMAGE_CHUNK):
            yield (IMAGE_FLAGS, region.address + offset,
                   data[offset:offset + IMAGE_CHUNK])


def _write_block(block: memoryview, package: _Package, number: int, flags: int,
                 target: int, content: memoryview) -> None:
    useful = len(content)
    payload: bytes | memoryview = content
    key_field = 0
    sealer = package.sealer
    if sealer is not None and (package.encrypt == "all" or flags == IMAGE_FLAGS):
        flags += ENCRYPTED_FLAG
        key_field = package.key_id
        aad = AAD_PREFIX + struct.pack(
            "<7I", package.family, flags, key_field, package.count, number, target, useful
        ) + sealer.salt
        payload, tag = sealer.seal(number, content, aad)
        block[SALT_OFFSET:SALT_OFFSET + SALT_SIZE] = sealer.salt
        block[TAG_OFFSET:TAG_OFFSET + TAG_SIZE] = tag
    struct.pack_into(
        "<11I", block, 0, SUF2_MAGIC_START, MAGIC_START_1, OUTER_FLAGS,
        target, 4 * ((HEADER_SIZE + useful + 3) // 4), number, package.count, package.family,
        useful, flags, key_field,
    )
    block[PAYLOAD_OFFSET:PAYLOAD_OFFSET + useful] = payload
    struct.pack_into("<I", block, END_MAGIC_OFFSET, MAGIC_END)

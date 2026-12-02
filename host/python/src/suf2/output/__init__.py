# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""SUF2 output: manifest signing and validated package construction."""

from suf2.input.regions import Segment, normalize
from suf2.keys.signing_key import load_signing_key
from suf2.output.encoder import encode_package, validate_encryption
from suf2.output.manifest import ManifestMetadata, build_manifest
from suf2.validation import EncryptionMode

__all__ = ["pack"]


def pack(regions: list[Segment], product: str, pem: bytes, *,
         key_id: int, family: int, security_version: int = 0, timestamp: int = 0,
         creator: str = "", encrypt: EncryptionMode = "none", master_key: bytes | None = None,
         master_key_id: int | None = None) -> bytes:
    regions = normalize(regions)
    metadata = ManifestMetadata.create(
        product, key_id, family, security_version, timestamp, creator
    )
    validate_encryption(encrypt, master_key, master_key_id)
    manifest = build_manifest(regions, metadata, load_signing_key(pem))
    return encode_package(
        manifest, regions, family=family, encrypt=encrypt,
        master_key=master_key, master_key_id=master_key_id,
    )

# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
from collections.abc import Sequence
from pathlib import Path

from suf2.bounds import EncryptionMode
from suf2.input.regions import Region, Segment, normalize
from suf2.keys.signing_key import load_signing_key
from suf2.output.encoder import encode_package, encode_package_to, validate_encryption
from suf2.output.manifest import ManifestMetadata, build_manifest
from suf2.output.publish import publish_exclusive_from


def pack(regions: Sequence[Segment], product: str, pem: bytes, *,
         key_id: int, family: int, security_version: int = 0, timestamp: int = 0,
         creator: str = "", encrypt: EncryptionMode = "none", master_key: bytes | None = None,
         master_key_id: int | None = None) -> bytes:
    """Sign and encode ``regions``; they are re-normalized so direct callers get the same checks."""
    image, manifest = _prepare_package(
        regions, product, pem, key_id=key_id, family=family,
        security_version=security_version, timestamp=timestamp, creator=creator,
        encrypt=encrypt, master_key=master_key, master_key_id=master_key_id,
    )
    return encode_package(
        manifest, image, family=family, encrypt=encrypt,
        master_key=master_key, master_key_id=master_key_id,
    )


def pack_to(path: Path, regions: Sequence[Segment], product: str, pem: bytes, *,
            key_id: int, family: int, security_version: int = 0, timestamp: int = 0,
            creator: str = "", encrypt: EncryptionMode = "none", master_key: bytes | None = None,
            master_key_id: int | None = None) -> None:
    """Sign and atomically publish a package without holding the complete output in memory."""
    image, manifest = _prepare_package(
        regions, product, pem, key_id=key_id, family=family,
        security_version=security_version, timestamp=timestamp, creator=creator,
        encrypt=encrypt, master_key=master_key, master_key_id=master_key_id,
    )
    publish_exclusive_from(
        path,
        lambda stream: encode_package_to(
            stream, manifest, image, family=family, encrypt=encrypt,
            master_key=master_key, master_key_id=master_key_id,
        ),
    )


def _prepare_package(regions: Sequence[Segment], product: str, pem: bytes, *,
                     key_id: int, family: int, security_version: int, timestamp: int,
                     creator: str, encrypt: EncryptionMode, master_key: bytes | None,
                     master_key_id: int | None) -> tuple[list[Region], bytes]:
    image = normalize(regions)
    metadata = ManifestMetadata.create(
        product, key_id, family, security_version, timestamp, creator
    )
    # Validate before signing; the encoder also validates when called directly.
    validate_encryption(encrypt, master_key, master_key_id)
    manifest = build_manifest(image, metadata, load_signing_key(pem))
    return image, manifest

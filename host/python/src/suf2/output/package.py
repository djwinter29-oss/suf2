# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
from collections.abc import Sequence

from suf2.bounds import EncryptionMode
from suf2.input.regions import Segment, normalize
from suf2.keys.signing_key import load_signing_key
from suf2.output.encoder import encode_package, validate_encryption
from suf2.output.manifest import ManifestMetadata, build_manifest


def pack(regions: Sequence[Segment], product: str, pem: bytes, *,
         key_id: int, family: int, security_version: int = 0, timestamp: int = 0,
         creator: str = "", encrypt: EncryptionMode = "none", master_key: bytes | None = None,
         master_key_id: int | None = None) -> bytes:
    """Sign and encode ``regions``; they are re-normalized so direct callers get the same checks."""
    image = normalize(regions)
    metadata = ManifestMetadata.create(
        product, key_id, family, security_version, timestamp, creator
    )
    # Fail before signing; encode_package repeats the check for direct callers.
    validate_encryption(encrypt, master_key, master_key_id)
    manifest = build_manifest(image, metadata, load_signing_key(pem))
    return encode_package(
        manifest, image, family=family, encrypt=encrypt,
        master_key=master_key, master_key_id=master_key_id,
    )

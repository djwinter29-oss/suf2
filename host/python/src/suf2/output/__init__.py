"""SUF2 output: manifest signing and validated package construction."""

from suf2.input.regions import normalize
from suf2.output.encoder import encode_package, validate_encryption
from suf2.output.manifest import ManifestMetadata, build_manifest

__all__ = ["pack"]


def pack(regions: list[tuple[int, bytes]], product: str, pem: bytes, *,
         key_id: int, family: int, security_version: int = 0, timestamp: int = 0,
         creator: str = "", encrypt: str = "none", master_key: bytes | None = None,
         master_key_id: int | None = None) -> bytes:
    regions = normalize(regions)
    metadata = ManifestMetadata.create(
        product, key_id, family, security_version, timestamp, creator
    )
    validate_encryption(encrypt, master_key, master_key_id)
    manifest = build_manifest(regions, metadata, pem)
    return encode_package(
        manifest, regions, family=family, encrypt=encrypt,
        master_key=master_key, master_key_id=master_key_id,
    )

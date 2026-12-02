from .blocks import _encode_suf2, validate_encryption
from ..input.image import normalize
from .manifest import ManifestMetadata, build_manifest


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
    return _encode_suf2(
        manifest, regions, family=family, encrypt=encrypt,
        master_key=master_key, master_key_id=master_key_id,
    )

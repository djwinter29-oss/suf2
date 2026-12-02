import hashlib
import struct
from dataclasses import dataclass

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def uint(value: object, bits: int, name: str, *, nonzero: bool = False) -> int:
    if (not isinstance(value, int) or isinstance(value, bool)
            or not int(nonzero) <= value < 1 << bits):
        raise ValueError(f"{name} must be {'a nonzero' if nonzero else 'an'} unsigned {bits}-bit integer")
    return value


def text_field(value: str, length: int, name: str, *, terminated: bool = False) -> bytes:
    limit = length - int(terminated)
    if (not isinstance(value, str) or len(value) > limit
            or any(not 0x20 <= ord(character) <= 0x7E for character in value)):
        raise ValueError(f"{name} must contain at most {limit} printable ASCII characters")
    return value.encode("ascii").ljust(length, b"\0")


@dataclass(frozen=True)
class ManifestMetadata:
    product: bytes
    key_id: int
    timestamp: int
    creator: bytes
    security_version: int
    family: int

    @classmethod
    def create(cls, product: str, key_id: int, family: int, security_version: int,
               timestamp: int, creator: str) -> "ManifestMetadata":
        product_field = text_field(product, 12, "Product name")
        creator_field = text_field(creator, 16, "Creator", terminated=True)
        uint(key_id, 32, "Signing-key ID", nonzero=True)
        uint(family, 32, "Family")
        uint(security_version, 32, "Security version")
        uint(timestamp, 64, "Timestamp")
        return cls(product_field, key_id, timestamp, creator_field, security_version, family)


def build_manifest(regions: list[tuple[int, bytes]], metadata: ManifestMetadata,
                   pem: bytes) -> bytes:
    if not pem.startswith(b"-----BEGIN PRIVATE KEY-----"):
        raise ValueError("Use an unencrypted PKCS#8 PEM private key")
    try:
        key = serialization.load_pem_private_key(pem, password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm) as error:
        raise ValueError("Cannot parse the PKCS#8 signing key") from error
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("Signing key must use ECDSA P-256")

    manifest = bytearray(b"SUF2" + metadata.product)
    manifest += struct.pack("<IIQ", metadata.key_id, len(regions), metadata.timestamp)
    manifest += metadata.creator + struct.pack(
        "<II", metadata.security_version, metadata.family
    )
    for address, content in regions:
        manifest += struct.pack("<II", address, len(content)) + hashlib.sha256(content).digest()
    signature = key.sign(b"SUF2-REGION-MANIFEST\0" + manifest, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(signature)
    s = min(s, ORDER - s)
    manifest += r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return bytes(manifest)

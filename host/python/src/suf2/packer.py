import hashlib
import os
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .image import normalize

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


def pack(regions: list[tuple[int, bytes]], product: str, pem: bytes, *,
         key_id: int, family: int, security_version: int = 0, timestamp: int = 0,
         creator: str = "", encrypt: str = "none", master_key: bytes | None = None,
         master_key_id: int | None = None) -> bytes:
    regions = normalize(regions)
    product_field = text_field(product, 12, "Product name")
    creator_field = text_field(creator, 16, "Creator", terminated=True)
    uint(key_id, 32, "Signing-key ID", nonzero=True)
    uint(family, 32, "Family")
    uint(security_version, 32, "Security version")
    uint(timestamp, 64, "Timestamp")
    if encrypt not in ("none", "firmware", "all"):
        raise ValueError("Encryption must be none, firmware or all")
    encryption_id = 0
    if encrypt == "none":
        if master_key is not None or master_key_id is not None:
            raise ValueError("Master-key options require encryption")
    else:
        if master_key is None or len(master_key) != 32 or not any(master_key):
            raise ValueError("Encryption requires a nonzero 32-byte master key")
        encryption_id = uint(master_key_id, 32, "Master-key ID", nonzero=True)
    if not pem.startswith(b"-----BEGIN PRIVATE KEY-----"):
        raise ValueError("Use an unencrypted PKCS#8 PEM private key")
    try:
        key = serialization.load_pem_private_key(pem, password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm) as error:
        raise ValueError("Cannot parse the PKCS#8 signing key") from error
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("Signing key must use ECDSA P-256")
    manifest = bytearray(b"SUF2" + product_field)
    manifest += struct.pack("<IIQ", key_id, len(regions), timestamp)
    manifest += creator_field + struct.pack("<II", security_version, family)
    for address, content in regions:
        manifest += struct.pack("<II", address, len(content)) + hashlib.sha256(content).digest()
    signature = key.sign(b"SUF2-REGION-MANIFEST\0" + manifest, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(signature)
    s = min(s, ORDER - s)
    manifest += r.to_bytes(32, "big") + s.to_bytes(32, "big")
    fragments = (len(manifest) + 431) // 432
    count = fragments + sum((len(content) + 255) // 256 for _, content in regions)
    aead = None
    salt = bytes(16)
    if master_key is not None:
        salt = os.urandom(16)
        package_key = HKDF(hashes.SHA256(), 32, salt, b"SUF2-PACKAGE-AEAD-v1").derive(master_key)
        aead = AESGCM(package_key)

    def chunks():
        for offset in range(0, len(manifest), 432):
            yield 10, offset, bytes(manifest[offset:offset + 432])
        for address, content in regions:
            for offset in range(0, len(content), 256):
                yield 8, address + offset, content[offset:offset + 256]

    result = bytearray()
    for number, (flags, target, content) in enumerate(chunks()):
        useful = len(content)
        key_field = 0
        block = bytearray(512)
        if aead is not None and (encrypt == "all" or flags == 8):
            flags += 1
            key_field = encryption_id
            aad = b"SUF2-PACKAGE-BLOCK-AEAD\0" + struct.pack(
                "<7I", family, flags, key_field, count, number, target, useful) + salt
            sealed = aead.encrypt(struct.pack("<I", number) + bytes(8), content, aad)
            content, tag = sealed[:-16], sealed[-16:]
            block[44:60] = salt
            block[60:76] = tag
        struct.pack_into("<11I", block, 0, 0x32465553, 0x9E5D5157, 0x2001,
                         target, 4 * ((44 + useful + 3) // 4), number, count, family,
                         useful, flags, key_field)
        block[76:76 + useful] = content
        struct.pack_into("<I", block, 508, 0x0AB16F30)
        result.extend(block)
    return bytes(result)

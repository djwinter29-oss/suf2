import os
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .manifest import uint


def validate_encryption(encrypt: str, master_key: bytes | None,
                        master_key_id: int | None) -> int:
    if encrypt not in ("none", "firmware", "all"):
        raise ValueError("Encryption must be none, firmware or all")
    if encrypt == "none":
        if master_key is not None or master_key_id is not None:
            raise ValueError("Master-key options require encryption")
        return 0
    if (not isinstance(master_key, bytes) or len(master_key) != 32
            or not any(master_key)):
        raise ValueError("Encryption requires a nonzero 32-byte master key")
    return uint(master_key_id, 32, "Master-key ID", nonzero=True)


def encode_suf2(manifest: bytes, regions: list[tuple[int, bytes]], *, family: int,
                encrypt: str, master_key: bytes | None,
                master_key_id: int | None) -> bytes:
    encryption_id = validate_encryption(encrypt, master_key, master_key_id)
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
            yield 10, offset, manifest[offset:offset + 432]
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
                "<7I", family, flags, key_field, count, number, target, useful
            ) + salt
            sealed = aead.encrypt(struct.pack("<I", number) + bytes(8), content, aad)
            content, tag = sealed[:-16], sealed[-16:]
            block[44:60] = salt
            block[60:76] = tag
        struct.pack_into(
            "<11I", block, 0, 0x32465553, 0x9E5D5157, 0x2001,
            target, 4 * ((44 + useful + 3) // 4), number, count, family,
            useful, flags, key_field,
        )
        block[76:76 + useful] = content
        struct.pack_into("<I", block, 508, 0x0AB16F30)
        result.extend(block)
    return bytes(result)

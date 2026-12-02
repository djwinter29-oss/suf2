# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
from pathlib import Path
import struct

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

PYTHON_ROOT = Path(__file__).resolve().parents[1]
SRC = PYTHON_ROOT / "src"
REPO_ROOT = PYTHON_ROOT.parents[1]


def signing_pem(key=None, curve=ec.SECP256R1):
    """PKCS#8 PEM of the given key, or of a new key on the given curve."""
    key = key or ec.generate_private_key(curve())
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def record(address, kind, payload=b""):
    value = bytes([len(payload)]) + address.to_bytes(2, "big") + bytes([kind]) + payload
    return ":" + (value + bytes([-sum(value) % 256])).hex()


def elf_fixture(payload=b"firmware", address=0x10010000, wide=False, segments=None):
    segments = [(address, payload)] if segments is None else segments
    size, phsize = (64, 56) if wide else (52, 32)
    header = bytearray(size)
    header[:7] = b"\x7fELF" + bytes([2 if wide else 1, 1, 1])
    struct.pack_into("<HHI", header, 16, 2, 40, 1)
    if wide:
        struct.pack_into("<Q", header, 32, size)
        struct.pack_into("<HHH", header, 52, size, phsize, len(segments))
    else:
        struct.pack_into("<I", header, 28, size)
        struct.pack_into("<HHH", header, 40, size, phsize, len(segments))
    headers, contents = bytearray(), bytearray()
    offset = size + phsize * len(segments)
    for physical, content in segments:
        if wide:
            headers += struct.pack("<II6Q", 1, 5, offset, physical + 0x10000, physical,
                                   len(content), len(content) + 8, 4)
        else:
            headers += struct.pack("<8I", 1, offset, physical + 0x10000, physical,
                                   len(content), len(content) + 8, 5, 4)
        contents += content
        offset += len(content)
    return bytes(header + headers + contents)


def uf2_block(address, payload, number, total, flags=0x2000, family=0xE48BFF56):
    block = struct.pack("<8I", 0x0A324655, 0x9E5D5157, flags, address, len(payload),
                        number, total, family)
    return block + payload + bytes(476 - len(payload)) + struct.pack("<I", 0x0AB16F30)


def uf2_fixture(segments, **fields):
    return b"".join(uf2_block(address, payload, index, len(segments), **fields)
                    for index, (address, payload) in enumerate(segments))

# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import base64
from pathlib import Path

from suf2.keys.pem import read_pem

BEGIN = "-----BEGIN SUF2 AES-256 MASTER KEY-----"
END = "-----END SUF2 AES-256 MASTER KEY-----"
BUNDLE_MAGIC = b"SUF2KMR1"
# Flag bit 0 is the only supported flag; key generation sets it.
SUPPORTED_FLAGS = 1


def encode_master_key(key: bytes) -> bytes:
    """Return the PEM text for a 32-byte master key (the inverse of ``load_master_key``)."""
    if len(key) != 32 or not any(key):
        raise ValueError("K_master must be 32 nonzero bytes")
    encoded = base64.b64encode(BUNDLE_MAGIC + bytes([SUPPORTED_FLAGS]) + key).decode("ascii")
    return f"{BEGIN}\n{encoded}\n{END}\n".encode("ascii")


def load_master_key(path: Path) -> bytes:
    data = read_pem(path, "PEM file is too large")
    try:
        lines = data.decode("ascii").splitlines()
    except UnicodeDecodeError as error:
        raise ValueError("PEM file must contain ASCII text") from error
    if (len(lines) < 3 or lines[0] != BEGIN or lines[-1] != END):
        raise ValueError("expected a SUF2 AES-256 MASTER KEY PEM block")
    encoded_lines = lines[1:-1]
    encoded = "".join(encoded_lines)
    if (not encoded_lines or any(not line or len(line) > 64 for line in encoded_lines)
            or encoded_lines != [encoded[i:i + 64] for i in range(0, len(encoded), 64)]):
        raise ValueError("PEM body must use canonical 64-character base64 lines")
    try:
        payload = base64.b64decode(encoded, validate=True)
    except ValueError as error:
        raise ValueError("PEM body must contain valid base64") from error
    if base64.b64encode(payload).decode("ascii") != encoded:
        raise ValueError("PEM body must contain canonical base64")
    if len(payload) != 41 or payload[:8] != BUNDLE_MAGIC:
        raise ValueError("PEM payload must contain a 41-byte SUF2KMR1 master-key bundle")
    flags, key = payload[8], payload[9:]
    if flags & ~SUPPORTED_FLAGS:
        raise ValueError("PEM bundle contains unsupported flags")
    if not any(key):
        raise ValueError("K_master must not be all zero")
    return key

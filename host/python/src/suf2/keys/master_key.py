# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import base64
from pathlib import Path

from suf2.bounds import MASTER_KEY_SIZE, is_master_key
from suf2.errors import SUF2Error
from suf2.keys.pem import read_pem

BEGIN = "-----BEGIN SUF2 AES-256 MASTER KEY-----"
END = "-----END SUF2 AES-256 MASTER KEY-----"
BUNDLE_MAGIC = b"SUF2KMR1"
TEST_ONLY_FLAG = 1
SUPPORTED_FLAGS = TEST_ONLY_FLAG
BUNDLE_SIZE = len(BUNDLE_MAGIC) + 1 + MASTER_KEY_SIZE
LINE_WIDTH = 64


def encode_master_key(key: bytes) -> bytes:
    """Return the PEM text for a 32-byte master key (the inverse of ``load_master_key``)."""
    if not is_master_key(key):
        raise SUF2Error("K_master must be 32 nonzero bytes")
    encoded = base64.b64encode(BUNDLE_MAGIC + bytes([SUPPORTED_FLAGS]) + key).decode("ascii")
    return f"{BEGIN}\n{encoded}\n{END}\n".encode("ascii")


def load_master_key(path: Path) -> bytes:
    key, _ = _load_master_key_with_status(path)
    return key


def _load_master_key_with_status(path: Path) -> tuple[bytes, bool]:
    """Return a master key and its bundle's test-only status for firmware build tooling."""
    data = read_pem(path)
    return _parse_bundle(_decode_pem_body(data))


def _decode_pem_body(data: bytes) -> bytes:
    """Return the base64-decoded body of a canonical SUF2 master-key PEM block."""
    try:
        lines = data.decode("ascii").splitlines()
    except UnicodeDecodeError as error:
        raise SUF2Error("PEM file must contain ASCII text") from error
    if len(lines) < 3 or lines[0] != BEGIN or lines[-1] != END:
        raise SUF2Error("expected a SUF2 AES-256 MASTER KEY PEM block")
    body = lines[1:-1]
    encoded = "".join(body)
    if (any(not line or len(line) > LINE_WIDTH for line in body)
            or body != [encoded[i:i + LINE_WIDTH] for i in range(0, len(encoded), LINE_WIDTH)]):
        raise SUF2Error("PEM body must use canonical 64-character base64 lines")
    try:
        payload = base64.b64decode(encoded, validate=True)
    except ValueError as error:
        raise SUF2Error("PEM body must contain valid base64") from error
    if base64.b64encode(payload).decode("ascii") != encoded:
        raise SUF2Error("PEM body must contain canonical base64")
    return payload


def _parse_bundle(payload: bytes) -> tuple[bytes, bool]:
    if len(payload) != BUNDLE_SIZE or not payload.startswith(BUNDLE_MAGIC):
        raise SUF2Error(
            f"PEM payload must contain a {BUNDLE_SIZE}-byte SUF2KMR1 master-key bundle")
    flags, key = payload[len(BUNDLE_MAGIC)], payload[len(BUNDLE_MAGIC) + 1:]
    if flags & ~SUPPORTED_FLAGS:
        raise SUF2Error("PEM bundle contains unsupported flags")
    if not any(key):
        raise SUF2Error("K_master must not be all zero")
    return key, bool(flags & TEST_ONLY_FLAG)

# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from suf2.errors import SUF2Error


def load_signing_key(pem: bytes) -> ec.EllipticCurvePrivateKey:
    if not pem.startswith(b"-----BEGIN PRIVATE KEY-----"):
        raise SUF2Error("Use an unencrypted PKCS#8 PEM private key")
    try:
        key = serialization.load_pem_private_key(pem, password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm) as error:
        raise SUF2Error("Cannot parse the PKCS#8 signing key") from error
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise SUF2Error("Signing key must use ECDSA P-256")
    return key

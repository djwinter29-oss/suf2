# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import hashlib
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

from suf2.bounds import CREATOR_LENGTH, PRODUCT_LENGTH, text_field, uint
from suf2.input.regions import Region

# Serialized manifest layout (see the specification): fixed header, region entries, signature.
MANIFEST_MAGIC = b"SUF2"
MANIFEST_FIXED_SIZE = 120
MANIFEST_REGION_SIZE = 40
MANIFEST_REGION_COUNT_OFFSET = 20
SIGNATURE_CONTEXT = b"SUF2-REGION-MANIFEST\0"
P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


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
        product_field = text_field(product, PRODUCT_LENGTH, "Product name")
        creator_field = text_field(creator, CREATOR_LENGTH, "Creator", terminated=True)
        uint(key_id, 32, "Signing-key ID", nonzero=True)
        uint(family, 32, "Family")
        uint(security_version, 32, "Security version")
        uint(timestamp, 64, "Timestamp")
        return cls(product_field, key_id, timestamp, creator_field, security_version, family)


def build_manifest(regions: list[Region], metadata: ManifestMetadata,
                   key: ec.EllipticCurvePrivateKey) -> bytes:
    manifest = bytearray(MANIFEST_MAGIC + metadata.product)
    manifest += struct.pack("<IIQ", metadata.key_id, len(regions), metadata.timestamp)
    manifest += metadata.creator + struct.pack(
        "<II", metadata.security_version, metadata.family
    )
    for region in regions:
        manifest += (struct.pack("<II", region.address, len(region.data))
                     + hashlib.sha256(region.data).digest())
    signature = key.sign(SIGNATURE_CONTEXT + manifest, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(signature)
    s = min(s, P256_ORDER - s)
    manifest += r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return bytes(manifest)

#!/usr/bin/env python3
"""Build a region-table SUF2 package from raw binary regions (development tool).

This is the firmware build and test producer for the current draft. The product
packers are host/python, host/dotnet and the dashboard; this script exists so
firmware builds and tests can make region-format packages, including optionally
encrypted ones, without those tools. It signs with a local PEM key, so do not
use it with product keys in an untrusted environment.

    suf2_region_pack.py --region 0x10010000:app.bin --key signing-private.pem \
        --product "suf2 demo" --family 0x12345678 --output app.suf2
"""

import argparse
import hashlib
import os
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CHUNK = 256
CONTENT_LIMIT = 432
SIGN_DOMAIN = b"SUF2-REGION-MANIFEST\0"
AEAD_DOMAIN = b"SUF2-PACKAGE-BLOCK-AEAD\0"
KDF_INFO = b"SUF2-PACKAGE-AEAD-v1"
ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _manifest(regions, product, key_id, timestamp, creator, security_version, family):
    if not isinstance(key_id, int) or not 0 < key_id <= 0xFFFFFFFF:
        raise ValueError("signing-key ID must be a nonzero 32-bit integer")
    name = product.encode("ascii")
    if not name or len(name) > 12 or not all(0x20 <= c < 0x7F for c in name):
        raise ValueError("product name must be 1 to 12 printable ASCII characters")
    tag = creator.encode("ascii")
    if len(tag) > 15 or not all(0x20 <= c < 0x7F for c in tag):
        raise ValueError("creator must be at most 15 printable ASCII characters")
    out = bytearray(b"SUF2" + name.ljust(12, b"\0"))
    out += struct.pack("<IIQ", key_id, len(regions), timestamp) + tag.ljust(16, b"\0")
    out += struct.pack("<II", security_version, family)
    for start, data in regions:
        out += struct.pack("<II", start, len(data)) + hashlib.sha256(data).digest()
    return out


def _check_regions(regions):
    previous_end = None
    for start, data in regions:
        if not data:
            raise ValueError("regions must not be empty")
        if start + len(data) > 1 << 32:
            raise ValueError("region exceeds the 32-bit address space")
        if previous_end is not None and start <= previous_end:
            raise ValueError("regions must be sorted, non-overlapping and non-adjacent")
        previous_end = start + len(data)


def _sign(manifest, key_pem):
    key = serialization.load_pem_private_key(key_pem, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise ValueError("signing key must be P-256")
    r, s = utils.decode_dss_signature(key.sign(SIGN_DOMAIN + bytes(manifest), ec.ECDSA(hashes.SHA256())))
    if s > ORDER // 2:
        s = ORDER - s
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def build_package(regions, key_pem, *, product="suf2 demo", key_id=1, family=0x12345678,
                  security_version=0, timestamp=0, creator="", encrypt="none",
                  master_key=None, master_key_id=1, salt=None):
    """Return (package_bytes, manifest). `regions` is a list of (start, bytes)."""
    if encrypt not in ("none", "firmware", "all"):
        raise ValueError("encrypt must be none, firmware or all")
    _check_regions(regions)
    manifest = _manifest(regions, product, key_id, timestamp, creator, security_version, family)
    manifest += _sign(manifest, key_pem)

    blocks = [(10, off, bytes(manifest[off:off + CONTENT_LIMIT])) for off in range(0, len(manifest), CONTENT_LIMIT)]
    for start, data in regions:
        blocks += [(8, start + off, data[off:off + CHUNK]) for off in range(0, len(data), CHUNK)]

    aead = None
    if encrypt != "none":
        if master_key is None or len(master_key) != 32 or not 0 < master_key_id <= 0xFFFFFFFF:
            raise ValueError("encryption needs a 32-byte master key and a nonzero master-key ID")
        salt = salt or os.urandom(16)
        aead = AESGCM(HKDF(hashes.SHA256(), 32, salt, KDF_INFO).derive(master_key))
    total = len(blocks)
    out = bytearray()
    for number, (flags, address, content) in enumerate(blocks):
        encrypted = aead is not None and (encrypt == "all" or flags == 8)
        flags += 1 if encrypted else 0
        key_field = master_key_id if encrypted else 0
        header = struct.pack("<IIIIIIIIIII", 0x32465553, 0x9E5D5157, 0x2001, address,
                             4 * ((44 + len(content) + 3) // 4), number, total, family,
                             len(content), flags, key_field)
        tag = bytes(16)
        block_salt = bytes(16)
        if encrypted:
            block_salt = salt
            aad = AEAD_DOMAIN + struct.pack("<IIIIIII", family, flags, key_field, total, number, address,
                                            len(content)) + salt
            sealed = aead.encrypt(struct.pack("<I", number) + bytes(8), content, aad)
            content, tag = sealed[:-16], sealed[-16:]
        block = header + block_salt + tag + content
        out += block.ljust(508, b"\0") + struct.pack("<I", 0x0AB16F30)
    return bytes(out), bytes(manifest)


def _parse_region(text):
    start, _, path = text.partition(":")
    if not path:
        raise argparse.ArgumentTypeError("expected ADDRESS:PATH")
    return int(start, 0), Path(path).read_bytes()


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--region", action="append", type=_parse_region, required=True,
                        metavar="ADDRESS:PATH", help="raw binary at a physical address; repeatable")
    parser.add_argument("--key", type=Path, required=True, help="PEM P-256 private signing key")
    parser.add_argument("--key-id", type=lambda v: int(v, 0), default=1)
    parser.add_argument("--product", default="suf2 demo")
    parser.add_argument("--family", type=lambda v: int(v, 0), default=0x12345678)
    parser.add_argument("--security-version", type=lambda v: int(v, 0), default=0)
    parser.add_argument("--creator", default="suf2-firmware")
    parser.add_argument("--encrypt", choices=("none", "firmware", "all"), default="none")
    parser.add_argument("--master-key", type=Path, help="SUF2 master-key PEM bundle")
    parser.add_argument("--master-key-id", type=lambda v: int(v, 0), default=1)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    key = None
    if args.encrypt != "none":
        if not args.master_key:
            parser.error("--encrypt needs --master-key")
        from suf2_master_keys_header import load_key
        key = load_key(args.master_key)[0]
    try:
        package, _ = build_package(sorted(args.region), args.key.read_bytes(), product=args.product,
                                   key_id=args.key_id, family=args.family,
                                   security_version=args.security_version, creator=args.creator,
                                   encrypt=args.encrypt, master_key=key, master_key_id=args.master_key_id)
    except ValueError as error:
        parser.error(str(error))
    args.output.write_bytes(package)
    print(f"wrote {args.output} ({len(package) // 512} blocks)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

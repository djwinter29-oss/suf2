#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Generate signing-key or master-key C headers for the SUF2 loader.

For signing keys, each input is ID:PATH, where ID is the nonzero 32-bit
signing-key identifier that packages carry and PATH is a PEM public key
(SubjectPublicKeyInfo) or a PEM/DER X.509 certificate. Only the public key is
used; certificates are not validated as a chain. The loader trusts every key
listed here equally.

For master keys, each input is ID:PATH, where PATH is a SUF2 AES-256 master-key
PEM bundle. Master-key headers are written with owner-only permissions.

    suf2_keys_header.py --key-type signing --output suf2_keys.h 1:key1.pem
    suf2_keys_header.py --key-type master --output suf2_master_keys.h 1:master.pem

With --production the script refuses example or test material: anything under
a --forbid-dir, certificates whose subject says "TEST ONLY", and test master
keys.
"""

import argparse
import os
import re
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "host/python/src"))
from suf2.keys.master_key import _load_master_key_with_status


def load_signing_key(path: Path) -> tuple[ec.EllipticCurvePublicKey, str | None]:
    data = path.read_bytes()
    subject = None
    if b"BEGIN CERTIFICATE" in data:
        cert = x509.load_pem_x509_certificate(data)
        key, subject = cert.public_key(), cert.subject.rfc4514_string()
    elif b"BEGIN PUBLIC KEY" in data:
        key = serialization.load_pem_public_key(data)
    elif b"PRIVATE KEY" in data:
        raise ValueError("this is a private key; give the loader only the public key or certificate")
    else:
        cert = x509.load_der_x509_certificate(data)
        key, subject = cert.public_key(), cert.subject.rfc4514_string()
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
        raise ValueError("not a P-256 (secp256r1) public key")
    return key, subject


def is_under(path: Path, folder: Path) -> bool:
    try:
        path.resolve().relative_to(folder.resolve())
        return True
    except ValueError:
        return False


def parse_key_spec(parser: argparse.ArgumentParser, spec: str) -> tuple[int, Path]:
    match = re.fullmatch(r"(\d+):(.+)", spec)
    if not match or not 0 < int(match.group(1)) <= 0xFFFFFFFF:
        parser.error(f"{spec}: expected ID:PATH with a nonzero 32-bit decimal ID")
    return int(match.group(1)), Path(match.group(2))


def write_header(path: Path, text: str, *, secret: bool) -> None:
    if secret:
        if path.exists() and path.read_text() == text:
            path.chmod(0o600)
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as file:
            os.fchmod(file.fileno(), 0o600)
            file.write(text)
    elif not path.exists() or path.read_text() != text:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--key-type", choices=("signing", "master"), required=True,
                        help="kind of key header to generate")
    parser.add_argument("keys", nargs="*", help="ID:PATH entries")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--production", action="store_true", help="reject example and test keys")
    parser.add_argument("--forbid-dir", type=Path, action="append", default=[],
                        help="folder of example material that --production refuses")
    args = parser.parse_args()

    if args.key_type == "signing" and not args.keys:
        parser.error("signing key headers require at least one key")

    entries, seen_ids, seen_keys = [], set(), set()
    for spec in args.keys:
        key_id, path = parse_key_spec(parser, spec)
        try:
            if args.key_type == "signing":
                key, subject = load_signing_key(path)
                if args.production and subject and "TEST ONLY" in subject.upper():
                    parser.error(f"{path}: certificate is marked TEST ONLY")
                point = key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
                value = point
            else:
                key, test_only = _load_master_key_with_status(path)
                if args.production and test_only:
                    parser.error(f"{path}: test master key is not allowed in a production build")
                value = key
        except (OSError, ValueError) as error:
            parser.error(f"{path}: {error}")

        if args.production and any(is_under(path, folder) for folder in args.forbid_dir):
            parser.error(f"{path}: example/test key folder is not allowed in a production build")
        if key_id in seen_ids:
            parser.error(f"{path}: duplicate key ID {key_id}")
        if args.key_type == "master" and value in seen_keys:
            parser.error(f"{path}: duplicate master key")
        seen_ids.add(key_id)
        seen_keys.add(value)
        entries.append((path.name, key_id, value))

    if args.key_type == "signing":
        lines = [
            "/* Generated by firmware/boards/cmake/suf2_keys_header.py. Do not edit. */",
            "#pragma once",
            "#include \"update_types.h\"",
            "",
            "static const boot_signing_key_t suf2_trusted_keys[] = {",
        ]
        for name, key_id, point in entries:
            lines.append(f"    /* {name}, key ID {key_id} */")
            lines.append(f"    {{ {key_id}u, {{")
            for i in range(0, len(point), 13):
                lines.append("        " + " ".join(f"0x{b:02x}," for b in point[i:i + 13]))
            lines.append("    }},")
        lines += ["};", "", f"#define SUF2_TRUSTED_KEY_COUNT {len(entries)}u", ""]
        secret = False
    else:
        lines = ['/* Generated secret key material. Never commit or publish this header. */',
                 '#pragma once', '#include "update_types.h"',
                 'static const boot_master_key_t suf2_master_keys[] = {']
        for _, key_id, key in entries:
            lines.append(f"    {{{key_id}u, {{" + ",".join(f"0x{v:02x}" for v in key) + "}},")
        if not entries:
            lines.append("    {0, {0}},")
        lines += ["};", f"#define SUF2_MASTER_KEY_COUNT {len(entries)}u", ""]
        secret = True

    write_header(args.output, "\n".join(lines), secret=secret)
    return 0


if __name__ == "__main__":
    sys.exit(main())

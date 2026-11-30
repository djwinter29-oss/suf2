#!/usr/bin/env python3
"""Generate a private firmware master-key table from SUF2 master-key PEM files.

Each input is ID:PATH, where ID is the nonzero 32-bit master-key identifier
that packages carry and PATH is a SUF2 AES-256 MASTER KEY PEM bundle.
"""

import argparse
import base64
import os
import re
from pathlib import Path

from suf2_keys_header import is_under


_PEM_BEGIN = "-----BEGIN SUF2 AES-256 MASTER KEY-----"
_PEM_END = "-----END SUF2 AES-256 MASTER KEY-----"
_PAYLOAD_PREFIX = b"SUF2KMR1"


def load_key(path):
    with path.open("rb") as file:
        data = file.read(16385)
    if len(data) > 16384:
        raise ValueError("PEM file is too large")
    try:
        lines = data.decode("ascii").splitlines()
    except UnicodeDecodeError as error:
        raise ValueError("PEM file must contain ASCII text") from error
    if len(lines) < 3 or lines[0] != _PEM_BEGIN or lines[-1] != _PEM_END:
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
    if len(payload) != 41 or payload[:8] != _PAYLOAD_PREFIX:
        raise ValueError("PEM payload must contain a 41-byte SUF2KMR1 master-key bundle")
    flags, key = payload[8], payload[9:]
    if flags & ~1:
        raise ValueError("PEM bundle contains unsupported flags")
    if not any(key):
        raise ValueError("K_master must not be all zero")
    return key, bool(flags & 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("keys", nargs="*", help="ID:PATH of a master-key PEM bundle")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--production", action="store_true")
    parser.add_argument("--forbid-dir", type=Path, action="append", default=[])
    args = parser.parse_args()
    entries, ids, secrets = [], set(), set()
    for spec in args.keys:
        match = re.fullmatch(r"(\d+):(.+)", spec)
        if not match or not 0 < int(match.group(1)) <= 0xFFFFFFFF:
            parser.error(f"{spec}: expected ID:PATH with a nonzero 32-bit decimal ID")
        key_id, path = int(match.group(1)), Path(match.group(2))
        try:
            key, test_only = load_key(path)
        except (OSError, ValueError) as error:
            parser.error(f"{path}: {error}")
        if args.production and (test_only or any(is_under(path, folder) for folder in args.forbid_dir)):
            parser.error(f"{path}: test master key is not allowed in a production build")
        if key_id in ids or key in secrets:
            parser.error(f"{path}: duplicate master key or ID")
        ids.add(key_id)
        secrets.add(key)
        entries.append((key_id, key))
    lines = ['/* Generated secret key material. Never commit or publish this header. */',
             '#pragma once', '#include "update_types.h"',
             'static const boot_master_key_t suf2_master_keys[] = {']
    for key_id, key in entries:
        lines.append(f"    {{{key_id}u, {{" + ",".join(f"0x{v:02x}" for v in key) + "}},")
    if not entries:
        lines.append("    {0, {0}},")
    lines += ["};", f"#define SUF2_MASTER_KEY_COUNT {len(entries)}u", ""]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    text = "\n".join(lines)
    if not args.output.exists() or args.output.read_text() != text:
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as file:
            os.fchmod(file.fileno(), 0o600)
            file.write(text)
    else:
        args.output.chmod(0o600)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

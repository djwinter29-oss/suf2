#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Generate a private firmware master-key table from SUF2 master-key PEM files.

Each input is ID:PATH, where ID is the nonzero 32-bit master-key identifier
that packages carry and PATH is a SUF2 AES-256 MASTER KEY PEM bundle.
"""

import argparse
import os
import re
import sys
from pathlib import Path

from suf2_keys_header import is_under


sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "host/python/src"))
from suf2.keys.master_key import _load_master_key_with_status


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
            key, test_only = _load_master_key_with_status(path)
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

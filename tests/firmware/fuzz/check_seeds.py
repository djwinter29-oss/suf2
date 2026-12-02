#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Materialize public known-answer seeds and prove the fuzz entry reaches crypto."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def write_seeds(directory):
    vectors = json.loads((Path(__file__).parents[1] / "vectors/dashboard.json").read_text())
    paths = []
    for vector in vectors["vectors"]:
        for kind in ("package", "manifest"):
            path = directory / f"{vector['name']}.{kind}"
            path.write_bytes(bytes.fromhex(vector[f"{kind}_hex"]))
            paths.append(str(path))
    return paths


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        sys.exit("usage: check_seeds.py SMOKE_EXECUTABLE [CORPUS_DIRECTORY]")
    if len(sys.argv) == 3:
        directory = Path(sys.argv[2])
        directory.mkdir(parents=True, exist_ok=True)
        subprocess.run([sys.argv[1], *write_seeds(directory)], check=True)
    else:
        with tempfile.TemporaryDirectory() as temporary:
            subprocess.run([sys.argv[1], *write_seeds(Path(temporary))], check=True)

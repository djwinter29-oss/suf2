#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Feed a frozen WebCrypto signature to the native prehashed provider API."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

fixture = json.loads((Path(__file__).parents[1] / "vectors/dashboard.json").read_text())
manifest = bytes.fromhex(fixture["vectors"][0]["manifest_hex"])
digest = hashlib.sha256(b"SUF2-REGION-MANIFEST\0" + manifest[:-64]).hexdigest()
subprocess.run([sys.argv[1], fixture["public_key_hex"], digest, manifest[-64:].hex()], check=True)

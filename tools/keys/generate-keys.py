# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Generate optional local test keys, not production credentials.

By default, creates signing-private.pem and signing-public.pem (P-256),
master-key.pem (the current SUF2 AES-256 master-key bundle), and
encryption-key.pem (a legacy direct-AES bundle, not accepted by current tools).
The master-key ID is selected separately when packing and provisioning;
the packer's --master-key-id must match the device's SUF2_DECRYPTION_KEYS ID.

Existing files are never overwritten. Output directories are owner-only
(0700), and key files are owner-only (0600). Never commit private keys,
compile signing private keys into firmware, or publish AES-key-bearing
headers or firmware. These generated keys are for local testing only.
Builds and releases do not call this utility.
"""

import argparse
import base64
from pathlib import Path
import secrets

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


def signing_material():
    key = ec.generate_private_key(ec.SECP256R1())
    return (
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                          serialization.NoEncryption()),
        key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo),
    )


def aes_material():
    label = secrets.token_bytes(16)
    while not any(label):
        label = secrets.token_bytes(16)
    payload = b"SUF2AES1\x01" + label + secrets.token_bytes(32)
    encoded = base64.b64encode(payload).decode("ascii")
    lines = "\n".join(encoded[i:i + 64] for i in range(0, len(encoded), 64))
    return f"-----BEGIN SUF2 AES-256 KEY-----\n{lines}\n-----END SUF2 AES-256 KEY-----\n".encode("ascii")


def master_material():
    payload = b"SUF2KMR1\x01" + secrets.token_bytes(32)
    encoded = base64.b64encode(payload).decode("ascii")
    return (
        "-----BEGIN SUF2 AES-256 MASTER KEY-----\n"
        f"{encoded}\n"
        "-----END SUF2 AES-256 MASTER KEY-----\n"
    ).encode("ascii")


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Examples:
  python3 tools/keys/generate-keys.py
  python3 tools/keys/generate-keys.py --master-only
  python3 tools/keys/generate-keys.py --aes-only
  python3 tools/keys/generate-keys.py --output /path/to/local-test-keys

The default output directory is Git-ignored. Custom output paths may not be.
Published default demo keys already exist in secret/; never use them in products.
""")
    parser.add_argument("--output", type=Path, default=Path(__file__).parent / "local",
                        help="Output directory (default: %(default)s)")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--aes-only", action="store_true", help="Add a legacy direct AES key only")
    group.add_argument("--master-only", action="store_true", help="Add a dedicated SUF2 K_master only")
    args = parser.parse_args()
    if args.master_only:
        names = ["master-key.pem"]
        values = [master_material()]
    else:
        names = [] if args.aes_only else ["signing-private.pem", "signing-public.pem"]
        names.append("encryption-key.pem")
        values = list(signing_material()) if not args.aes_only else []
        values.append(aes_material())
        if not args.aes_only:
            names.append("master-key.pem")
            values.append(master_material())
    paths = [args.output / name for name in names]
    if any(path.exists() for path in paths):
        parser.error("Output files already exist; refusing to overwrite keys")
    args.output.mkdir(parents=True, exist_ok=True)
    args.output.chmod(0o700)
    for path, value in zip(paths, values):
        with path.open("xb") as file:
            path.chmod(0o600)
            file.write(value)
    print("Created local key material. Never use it in production.")


if __name__ == "__main__":
    main()
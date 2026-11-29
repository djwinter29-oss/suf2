"""Create local test material; never publish or provision the private key."""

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


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate local P-256 and AES-256 keys.")
    parser.add_argument("--output", type=Path, default=Path(__file__).parent / "local")
    parser.add_argument("--aes-only", action="store_true", help="Add an AES key without changing signing keys")
    args = parser.parse_args()
    names = [] if args.aes_only else ["signing-private.pem", "signing-public.pem"]
    names.append("encryption-key.pem")
    paths = [args.output / name for name in names]
    if any(path.exists() for path in paths):
        parser.error("Output files already exist; refusing to overwrite keys")
    args.output.mkdir(parents=True, exist_ok=True)
    args.output.chmod(0o700)
    values = list(signing_material()) if not args.aes_only else []
    values.append(aes_material())
    for path, value in zip(paths, values):
        with path.open("xb") as file:
            path.chmod(0o600)
            file.write(value)
    print("Created local key material. Never use it in production.")


if __name__ == "__main__":
    main()
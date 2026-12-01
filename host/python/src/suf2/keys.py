import base64
import os
from pathlib import Path
import secrets
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


def generate_keys(output: Path, kind: str = "all") -> None:
    if kind not in ("all", "signing", "master"):
        raise ValueError("Invalid key kind.")
    names = ([] if kind == "master" else ["signing-private.pem", "signing-public.pem"])
    if kind != "signing":
        names.append("master-key.pem")
    paths = [output / name for name in names]
    if any(path.exists() or path.is_symlink() for path in paths):
        raise ValueError("Output files already exist; refusing to overwrite keys.")
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix" and output.stat().st_mode & 0o077:
        raise ValueError("Output directory must not allow group or other access.")

    material = []
    if kind != "master":
        key = ec.generate_private_key(ec.SECP256R1())
        material.extend((
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()),
            key.public_key().public_bytes(serialization.Encoding.PEM,
                                          serialization.PublicFormat.SubjectPublicKeyInfo),
        ))
    if kind != "signing":
        master = secrets.token_bytes(32)
        while not any(master):
            master = secrets.token_bytes(32)
        encoded = base64.b64encode(b"SUF2KMR1\x01" + master)
        material.append(b"-----BEGIN SUF2 AES-256 MASTER KEY-----\n" + encoded
                        + b"\n-----END SUF2 AES-256 MASTER KEY-----\n")
    created = []
    try:
        for path, value in zip(paths, material):
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created.append(path)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(value)
    except OSError:
        for path in created:
            try:
                path.unlink(missing_ok=True)
            except OSError as cleanup_error:
                print(f"Error: Cannot remove incomplete key '{path}': {cleanup_error}",
                      file=sys.stderr)
        raise


def load_master_key(path: Path) -> tuple[bytes, bool]:
    with path.open("rb") as source:
        data = source.read(16385)
    if len(data) > 16384:
        raise ValueError("PEM file is too large")
    try:
        lines = data.decode("ascii").splitlines()
    except UnicodeDecodeError as error:
        raise ValueError("PEM file must contain ASCII text") from error
    if (len(lines) < 3 or lines[0] != "-----BEGIN SUF2 AES-256 MASTER KEY-----"
            or lines[-1] != "-----END SUF2 AES-256 MASTER KEY-----"):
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
    if len(payload) != 41 or payload[:8] != b"SUF2KMR1":
        raise ValueError("PEM payload must contain a 41-byte SUF2KMR1 master-key bundle")
    flags, key = payload[8], payload[9:]
    if flags & ~1:
        raise ValueError("PEM bundle contains unsupported flags")
    if not any(key):
        raise ValueError("K_master must not be all zero")
    return key, bool(flags & 1)

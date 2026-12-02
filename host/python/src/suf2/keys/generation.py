import base64
import os
from pathlib import Path
import secrets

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
    except OSError as error:
        failures = []
        for path in created:
            try:
                path.unlink(missing_ok=True)
            except OSError as cleanup_error:
                failures.append(f"cannot remove incomplete key '{path}': {cleanup_error}")
        if failures:
            reason = error.strerror or type(error).__name__
            raise OSError(error.errno, "; ".join([reason, *failures])) from error
        raise

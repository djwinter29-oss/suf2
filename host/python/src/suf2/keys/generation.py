# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
import os
import secrets
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from suf2.bounds import KEY_KINDS, MASTER_KEY_SIZE, KeyKind
from suf2.errors import SUF2Error
from suf2.keys.cleanup import remove_incomplete
from suf2.keys.master_key import encode_master_key


def generate_keys(output: Path, kind: KeyKind = "all") -> None:
    if kind not in KEY_KINDS:
        raise SUF2Error("Invalid key kind.")
    names = ([] if kind == "master" else ["signing-private.pem", "signing-public.pem"])
    if kind != "signing":
        names.append("master-key.pem")
    paths = [output / name for name in names]
    if any(path.exists() or path.is_symlink() for path in paths):
        raise SUF2Error("Output files already exist; refusing to overwrite keys.")
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix" and output.stat().st_mode & 0o077:
        raise SUF2Error("Output directory must not allow group or other access.")
    _write_private(paths, _create_material(kind))


def _create_material(kind: KeyKind) -> list[bytes]:
    material = []
    if kind != "master":
        key = ec.generate_private_key(ec.SECP256R1())
        material.append(key.private_bytes(serialization.Encoding.PEM,
                                          serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
        material.append(key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    if kind != "signing":
        master = secrets.token_bytes(MASTER_KEY_SIZE)
        while not any(master):
            master = secrets.token_bytes(MASTER_KEY_SIZE)
        material.append(encode_master_key(master))
    return material


def _write_private(paths: list[Path], material: list[bytes]) -> None:
    created = []
    try:
        for path, value in zip(paths, material):
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created.append(path)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(value)
    except OSError as error:
        remove_incomplete(created, error)
        raise

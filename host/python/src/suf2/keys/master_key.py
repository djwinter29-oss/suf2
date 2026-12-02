import base64
from pathlib import Path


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

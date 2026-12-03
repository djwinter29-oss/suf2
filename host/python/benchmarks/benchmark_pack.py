# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Non-gating comparison of in-memory packing and streaming package publication."""

import argparse
import json
import platform
import statistics
import tempfile
import time
import tracemalloc
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import suf2

MIB = 1024 * 1024


def _arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--size-mib", type=int, default=16)
    parser.add_argument("--iterations", type=int, default=3)
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--encrypt", choices=("none", "firmware", "all"), default="none")
    arguments = parser.parse_args()
    if not 1 <= arguments.size_mib <= 16:
        parser.error("--size-mib must be between 1 and 16")
    if arguments.iterations < 1:
        parser.error("--iterations must be positive")
    if arguments.warmups < 0:
        parser.error("--warmups cannot be negative")
    return arguments


def _run(method: str, path: Path, regions: list[tuple[int, bytes]], pem: bytes,
         encrypt: str) -> None:
    options = {
        "key_id": 1,
        "family": 7,
        "encrypt": encrypt,
        "master_key": bytes(range(1, 33)) if encrypt != "none" else None,
        "master_key_id": 1 if encrypt != "none" else None,
    }
    if method == "pack_and_publish":
        package = suf2.pack(regions, "bench", pem, **options)
        suf2.publish_exclusive(path, package)
    else:
        suf2.pack_to(path, regions, "bench", pem, **options)


def _measure(method: str, root: Path, regions: list[tuple[int, bytes]], pem: bytes,
             encrypt: str, iterations: int, warmups: int) -> dict[str, object]:
    run_number = 0

    def run() -> None:
        nonlocal run_number
        path = root / f"{method}-{run_number}.suf2"
        run_number += 1
        try:
            _run(method, path, regions, pem, encrypt)
        finally:
            path.unlink(missing_ok=True)

    for _ in range(warmups):
        run()

    elapsed: list[float] = []
    for _ in range(iterations):
        started = time.perf_counter()
        run()
        elapsed.append(time.perf_counter() - started)

    peaks: list[float] = []
    for _ in range(iterations):
        tracemalloc.start()
        try:
            run()
            _, peak = tracemalloc.get_traced_memory()
            peaks.append(peak / MIB)
        finally:
            tracemalloc.stop()

    return {
        "median_seconds": statistics.median(elapsed),
        "range_seconds": [min(elapsed), max(elapsed)],
        "median_incremental_traced_peak_mib": statistics.median(peaks),
        "range_incremental_traced_peak_mib": [min(peaks), max(peaks)],
    }


def main() -> int:
    arguments = _arguments()
    image = bytes(range(256)) * (arguments.size_mib * 4096)
    regions = [(0x10010000, image)]
    signing_key = ec.generate_private_key(ec.SECP256R1())
    pem = signing_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    with tempfile.TemporaryDirectory(prefix="suf2-python-bench-") as folder:
        results = {
            method: _measure(
                method, Path(folder), regions, pem, arguments.encrypt,
                arguments.iterations, arguments.warmups,
            )
            for method in ("pack_and_publish", "pack_to")
        }

    print(json.dumps({
        "python": platform.python_version(),
        "platform": platform.platform(),
        "size_mib": arguments.size_mib,
        "encrypt": arguments.encrypt,
        "iterations": arguments.iterations,
        "warmups": arguments.warmups,
        "input_preloaded_before_tracemalloc": True,
        "results": results,
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

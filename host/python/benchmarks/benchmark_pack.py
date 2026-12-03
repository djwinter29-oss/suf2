# SPDX-License-Identifier: BSD-3-Clause
# Copyright (c) 2026 Ji Dong
"""Non-gating comparison of in-memory packing and streaming package publication."""

import argparse
import json
import multiprocessing
import platform
import statistics
import sys
import tempfile
import time
import tracemalloc
from concurrent.futures import ProcessPoolExecutor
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


def _measure_sample(method: str, size_mib: int, encrypt: str,
                    warmups: int) -> tuple[float, float, float | None]:
    image = bytes(range(256)) * (size_mib * 4096)
    regions = [(0x10010000, image)]
    signing_key = ec.generate_private_key(ec.SECP256R1())
    pem = signing_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    run_number = 0

    def run() -> None:
        nonlocal run_number
        path = root / f"{method}-{run_number}.suf2"
        run_number += 1
        try:
            _run(method, path, regions, pem, encrypt)
        finally:
            path.unlink(missing_ok=True)

    with tempfile.TemporaryDirectory(prefix="suf2-python-bench-") as folder:
        root = Path(folder)
        for _ in range(warmups):
            run()

        started = time.perf_counter()
        run()
        elapsed = time.perf_counter() - started
        peak_rss = _peak_process_rss_mib()

        tracemalloc.start()
        try:
            run()
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

    return elapsed, peak / MIB, peak_rss


def _peak_process_rss_mib() -> float | None:
    try:
        import resource
    except ImportError:
        return None
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if sys.platform == "darwin":
        return peak / MIB
    if sys.platform.startswith("linux"):
        return peak / 1024
    return None


def _measure_isolated(method: str, size_mib: int, encrypt: str,
                      warmups: int) -> tuple[float, float, float | None]:
    context = multiprocessing.get_context("spawn")
    with ProcessPoolExecutor(max_workers=1, mp_context=context) as executor:
        return executor.submit(_measure_sample, method, size_mib, encrypt, warmups).result()


def _summarize(samples: list[tuple[float, float, float | None]]) -> dict[str, object]:
    elapsed = [sample[0] for sample in samples]
    traced_peaks = [sample[1] for sample in samples]
    rss_peaks = [sample[2] for sample in samples if sample[2] is not None]
    return {
        "median_seconds": statistics.median(elapsed),
        "range_seconds": [min(elapsed), max(elapsed)],
        "median_incremental_traced_peak_mib": statistics.median(traced_peaks),
        "range_incremental_traced_peak_mib": [min(traced_peaks), max(traced_peaks)],
        "median_peak_process_rss_mib": statistics.median(rss_peaks) if rss_peaks else None,
        "range_peak_process_rss_mib": [min(rss_peaks), max(rss_peaks)] if rss_peaks else None,
    }


def main() -> int:
    arguments = _arguments()
    methods = ("pack_and_publish", "pack_to")
    samples = {method: [] for method in methods}
    for iteration in range(arguments.iterations):
        order = methods if iteration % 2 == 0 else tuple(reversed(methods))
        for method in order:
            samples[method].append(_measure_isolated(
                method, arguments.size_mib, arguments.encrypt, arguments.warmups
            ))
    results = {method: _summarize(samples[method]) for method in methods}

    print(json.dumps({
        "python": platform.python_version(),
        "platform": platform.platform(),
        "size_mib": arguments.size_mib,
        "encrypt": arguments.encrypt,
        "iterations": arguments.iterations,
        "warmups": arguments.warmups,
        "input_preloaded_before_tracemalloc": True,
        "sample_order_alternates": True,
        "rss_isolated_per_method": True,
        "results": results,
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

# Python performance and reliability test record: 2026-12-03

## Result and provenance

**Result: Pass.** All 79 Python host tests passed. Strict Mypy, Ruff, Python
bytecode compilation, and whitespace checks passed. The focused benchmark
showed substantially lower incremental traced allocation when using
`pack_to()` instead of building package bytes with `pack()` before publication.
This is a non-gating local measurement, not a throughput qualification.

- Run date: **2026-12-03 UTC**.
- Base revision: `42eb993613b5c333535b900993faae0fa77c61d8`.
- Worktree: modified for the benchmark runner, its documentation, and a typing
  correction in the encoder.
- Platform: Linux ARM64, glibc `2.41`.
- Python: `3.13.5`; Mypy: `1.15.0`; Ruff: `0.17.6`.
- Benchmark input is created before `tracemalloc` starts. The reported traced
  peak is incremental Python allocation during packaging/publication, not
  total process memory or RSS.

SHA-256 identities for benchmark, implementation and focused regression-test
sources:

| File | SHA-256 |
| --- | --- |
| `host/python/benchmarks/benchmark_pack.py` | `31658bbea5df66093260b5b3fcb54192508fb46a3832429c51ce7f1add2162f3` |
| `host/python/src/suf2/output/encoder.py` | `b4e50ea4c75e9740c49ad08a01d938e58e4a22e5246f62758eaea6a18f17e2ba` |
| `host/python/src/suf2/output/manifest.py` | `34cf6d94a135e8f2c25f71e3853fe9a6fab1562df8e7a1881c9730fc735b5257` |
| `host/python/src/suf2/output/package.py` | `d4117b2cadd0e8cf3d0c9c87ae933c483e640049c6feb7f124c6532643c9f83d` |
| `host/python/src/suf2/output/publish.py` | `06f0ba397a496b0fcbd5bf9ad24f48d1e27edf24d0d479c6df4a3af0684fe351` |
| `host/python/src/suf2/output/stream.py` | `636ada38a473990fe52183d5ccd22a3ac5e856f2a636384922ffc05eaab3fb27` |
| `host/python/tests/output/test_encoder.py` | `50f0db3ac213b2d77c6ba7b9facc6e972d9f5254b3a90704b968173d5e2e2b64` |
| `host/python/tests/output/test_pack.py` | `1a9cd1a127f75442a0265c41b60198994d6289f00c677bc5a6742c44c05ed533` |
| `host/python/tests/output/test_publish.py` | `026e99bc2f1bb173b66160e321af23ac673d9d5be9eca563c0dcb044ee630da6` |

This is a follow-up to the [.NET allocation and performance test record](2026-12-03-dotnet-allocation-checks.md).

## Commands

From the repository root:

```sh
PYTHONPATH=host/python/src python3 -m unittest discover -s host/python/tests -v
(cd host/python && python3 -m mypy)
python3 -m venv /tmp/suf2-ruff-check
/tmp/suf2-ruff-check/bin/python -m pip install ruff
(cd host/python && /tmp/suf2-ruff-check/bin/ruff check .)
python3 -m compileall -q host/python/src host/python/tests host/python/benchmarks
git diff --check

PYTHONPATH=host/python/src python3 host/python/benchmarks/benchmark_pack.py \
  --size-mib 16 --iterations 3 --warmups 1 --encrypt none
```

The test suite completed with **79 tests passed**. Mypy reported no issues in
28 source files; Ruff reported all checks passed. Compilation and whitespace
checks exited successfully.

## Benchmark observations

The benchmark compares `pack()` followed by `publish_exclusive()` with
`pack_to()`. It uses one preloaded 16 MiB image region, an ephemeral P-256
signing key, and no encryption. Each method has one warmup, three wall-time
samples, and three separate `tracemalloc` samples. Output files are temporary
and removed after each sample.

| Method | Median wall time (range) | Median incremental traced peak (range) |
| --- | ---: | ---: |
| `pack()` + `publish_exclusive()` | 0.7161 s (0.7095-0.7575 s) | 35.3586 MiB (35.3585-35.3586 MiB) |
| `pack_to()` | 0.6977 s (0.6952-0.6984 s) | 0.0085 MiB (0.0085-0.0085 MiB) |

The result supports the intended lower-allocation behavior of the streaming
API. The timing samples are too few and host-specific to establish a general
speed improvement; no performance threshold is asserted. The benchmark does
not measure encryption, concurrent load, disk-device throughput, peak process
memory, or hardware behavior.

## Limits

- The input image and signing key are created before tracing, so the memory
  numbers exclude those allocations. They are Python traced-heap peaks, not
  RSS or a complete measure of process memory.
- The benchmark is exploratory and non-gating. Three iterations on one Linux
  ARM64 host are not a cross-platform performance baseline.
- The benchmark uses plaintext packaging only; it makes no claim about
  encrypted-package performance.
- Passing host tests and static checks does not establish full SUF2
  conformance, independent security review, production readiness, or hardware
  validation.

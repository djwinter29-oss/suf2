# .NET allocation-focused test record: 2026-12-03

## Result and provenance

**Result: Pass.** Thirteen existing allocation-focused .NET tests passed:
five Core cases and eight public API cases. These are allocation checks, not
throughput benchmarks, a complete performance qualification, or evidence of
hardware behavior.

A separate, non-gating 21-sample local benchmark run is recorded below. It
adds repeatable throughput observations, not CI performance thresholds.

- Run date: **2026-12-03 UTC**.
- Base revision: `d255a64`.
- Worktree: modified; the measured Core/API test sources were unchanged by the
  app-structure changes in progress.
- Platform: Linux `aarch64`, glibc `2.41`.
- .NET SDK: `10.0.404`; runtime: `10.0.15`.
- Results are `GC.GetAllocatedBytesForCurrentThread` observations emitted by
  the tests. Tests warm up the operation before measuring where applicable.
- Throughput run: 21 timed samples per operation after three warmups; median
  and observed range reported by the dependency-free benchmark utility.

SHA-256 identities for the measured test and benchmark sources:

| File | SHA-256 |
| --- | --- |
| `host/dotnet/tests/Suf2.Core.Tests/Input/Formats/IntelHexImageReaderTests.cs` | `5cc299c677cadae337344fecb3b0b7942ed3ce795becb174afd96aa3772f1e9c` |
| `host/dotnet/tests/Suf2.Core.Tests/Input/Formats/Uf2ImageReaderTests.cs` | `4e34e13310187a8d018e9565ea371e183b4140122a1cb89a756a003d1e70470a` |
| `host/dotnet/tests/Suf2.Api.Tests/Suf2PackerTests.cs` | `ea448abddb23aeb43e18ae4fb26b1e7f55d50280f5c7420eeabea48217491fe7` |
| `host/dotnet/benchmarks/Suf2.Performance/Program.cs` | `19d76e5c1a9d90170350f890303e317a5942c2f198c0e0ada768e75a8ebc46f5` |

This is a follow-up to the [2026-12-02 host functional test record](2026-12-02-host-functional-tests.md), not a change to that run's results.

## Commands

From the repository root:

```sh
dotnet test host/dotnet/tests/Suf2.Core.Tests/Suf2.Core.Tests.csproj \
  -c Release --no-build --no-restore \
  --filter 'FullyQualifiedName~Large_import_reuses_line_and_record_storage|FullyQualifiedName~CRLF_records_do_not_allocate_phantom_empty_lines|FullyQualifiedName~Sorting_large_reversed_input_does_not_duplicate_block_storage|FullyQualifiedName~Excess_loaded_bytes_are_rejected_before_copying_image_data' \
  --logger 'console;verbosity=detailed'

dotnet test host/dotnet/tests/Suf2.Api.Tests/Suf2.Api.Tests.csproj \
  -c Release --no-build --no-restore \
  --filter 'FullyQualifiedName~Invalid_encryption_is_rejected_before_merging_images_or_allocating_output' \
  --logger 'console;verbosity=detailed'

dotnet run -c Release \
  --project host/dotnet/benchmarks/Suf2.Performance -- --iterations 21
```

## Measurements

| Test scenario | Observed allocation | Test ceiling / outcome |
| --- | ---: | --- |
| Import 1 MiB Intel HEX with 16-byte records | 3,164,680 bytes | `< 4,194,304`; Pass |
| Import 1 MiB Intel HEX with 128-byte records | 3,164,496 bytes | `< 4,194,304`; Pass |
| Parse 10,000 HEX records, LF vs. CRLF | 61,368 vs. 61,368 bytes | Delta 0; within ±32,768; Pass |
| Reject UF2 containing 19,040,000 loaded bytes | 1,320,616 bytes | `< 2,097,152`; Pass |
| Convert 4,096 reversed UF2 blocks | 151,776 bytes | `< 262,144`; Pass |
| Reject invalid encryption settings across `Pack`, `Build`, `WriteTo`, and `WriteExclusive`, with adjacent and non-adjacent 8 MiB inputs | 1,112 bytes for six cases; 1,136 bytes for two `Build` cases | `< 65,536` per case; all eight Pass |

The HEX checks measure allocations for full image loads. The UF2 rejection
case checks that an over-limit image is rejected without copying the complete
loaded image; the reversed-block case checks conversion without duplicating
block storage. The API cases check validation before image merging or output
allocation.

## Throughput observations

The benchmark utility creates deterministic 1 MiB BIN and Intel HEX fixtures
in a temporary directory, generates ephemeral in-memory signing/encryption
keys, performs three warmups, then reports median and min-to-max time over 21
samples. Files are warm-cache for measured imports. Throughput is calculated
from the 1 MiB input payload divided by median elapsed time; `WriteTo` targets
`Stream.Null`, so these are processing rates, not storage-device rates.

| Scenario | Median (range) | Effective payload rate | Managed allocation per operation |
| --- | ---: | ---: | ---: |
| BIN import, 1 MiB | 1.68 ms (1.41-3.61) | 595.3 MiB/s | 1,053,309 bytes |
| Intel HEX import, 128-byte records, 1 MiB | 40.29 ms (38.77-44.70) | 24.8 MiB/s | 3,164,656 bytes |
| Signed `WriteTo(Stream.Null)`, 1 MiB | 7.61 ms (7.54-7.92) | 131.4 MiB/s | 2,377 bytes |
| Signed in-memory `Build`, 1 MiB | 10.35 ms (9.37-11.57) | 96.6 MiB/s | 2,101,152 bytes |
| Fully encrypted in-memory `Build`, 1 MiB | 48.77 ms (45.33-87.75) | 20.5 MiB/s | 2,100,925 bytes |

These are local observations on the platform above, not before/after claims,
performance guarantees, or timing gates. The wider range for encrypted builds
is retained rather than hidden by the median.

## Limits

- These results measure managed allocations on this runtime and machine; they
  do not measure peak process memory, GC pauses, latency under concurrency, or
  behavior on other operating systems and runtimes.
- The benchmark utility is exploratory and non-gating. It does not measure
  peak process memory, disk-write throughput, concurrent load, or hardware
  behavior; no timing threshold is asserted.
- These checks do not establish full SUF2 conformance, product readiness, or
  hardware performance.

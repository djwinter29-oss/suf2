# .NET allocation and performance test record: 2026-12-03

## Result and provenance

**Result: Pass.** Thirteen existing allocation-focused .NET tests passed:
five Core cases and eight public API cases. These are allocation checks, not
throughput benchmarks, a complete performance qualification, or evidence of
hardware behavior.

A separate, non-gating local benchmark run is recorded below. It adds
repeatable throughput observations, not CI performance thresholds.
The full .NET suite also passed after the HEX optimization: 55 Core, 45 public
API, and 129 App tests (229 total). The run emitted the existing Avalonia
`AVA3001` warning.

- Run date: **2026-12-03 UTC**.
- Base revision: `d255a64`.
- Worktree: modified; the measured Core/API test sources were unchanged by the
  app-structure changes in progress.
- Platform: Linux `aarch64`, glibc `2.41`.
- .NET SDK: `10.0.404`; runtime: `10.0.15`.
- Allocation-test results use `GC.GetAllocatedBytesForCurrentThread`; tests
  warm up the operation before measuring where applicable. Benchmark allocation
  estimates use the same counter over the timed synchronous operations.
- Throughput run: three independent processes, each with 21 timed samples
  per operation after three warmups. The table reports the median of the
  per-process medians and the full observed sample range.

SHA-256 identities for the measured test and benchmark sources:

| File | SHA-256 |
| --- | --- |
| `host/dotnet/tests/Suf2.Core.Tests/Input/Formats/IntelHexImageReaderTests.cs` | `5cc299c677cadae337344fecb3b0b7942ed3ce795becb174afd96aa3772f1e9c` |
| `host/dotnet/tests/Suf2.Core.Tests/Input/Formats/Uf2ImageReaderTests.cs` | `4e34e13310187a8d018e9565ea371e183b4140122a1cb89a756a003d1e70470a` |
| `host/dotnet/tests/Suf2.Api.Tests/Suf2PackerTests.cs` | `ea448abddb23aeb43e18ae4fb26b1e7f55d50280f5c7420eeabea48217491fe7` |
| `host/dotnet/src/Suf2.Core/Input/Formats/IntelHexImageReader.cs` | `b8755b4f4775af1c0f938129bac3e62d6aaa2db14acace13e2f67654e1b4f058` |
| `host/dotnet/benchmarks/Suf2.Performance/Program.cs` | `76c963bd57051bfdda5012e9bf234c42b4017ad44b8350b5cb7cadc8cead421b` |

This is a follow-up to the [2026-12-02 host functional test record](2026-12-02-host-functional-tests.md), not a change
to that run's results.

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

dotnet build host/dotnet/benchmarks/Suf2.Performance/Suf2.Performance.csproj -c Release
for run in 1 2 3; do
  dotnet run -c Release --no-build \
    --project host/dotnet/benchmarks/Suf2.Performance -- --iterations 21
done

# Optional CPU-sampling profile of the mixed benchmark run
dotnet tool install dotnet-trace --version 10.0.750501 \
  --tool-path /tmp/suf2-dotnet-tools
/tmp/suf2-dotnet-tools/dotnet-trace collect \
  --profile dotnet-sampled-thread-time \
  -o /tmp/suf2-dotnet-performance.nettrace -- \
  dotnet host/dotnet/benchmarks/Suf2.Performance/bin/Release/net10.0/Suf2.Performance.dll \
  --iterations 21
/tmp/suf2-dotnet-tools/dotnet-trace report \
  /tmp/suf2-dotnet-performance.nettrace topN --number 20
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
keys, and performs three warmups before each 21-sample operation. Each process
reports its median and sample range; the table uses the median and range of
the three process medians, plus the full sample range across all processes.
Files are warm-cache for measured imports. Throughput is calculated from the
1 MiB payload divided by the median of process medians. `WriteTo` targets
`Stream.Null`, so these are processing rates, not storage-device rates.
Allocation is the mean of the three per-process averages.

| Scenario | Median of process medians (range) | Full sample range | Effective payload rate | Managed allocation per operation |
| --- | ---: | ---: | ---: | ---: |
| BIN import, 1 MiB | 1.73 ms (1.67-1.75) | 1.29-3.46 ms | 578.0 MiB/s | 1,053,309 bytes |
| Intel HEX import, 128-byte records, 1 MiB | 25.12 ms (24.97-25.65) | 23.63-138.87 ms | 39.8 MiB/s | 3,164,656 bytes |
| Signed `WriteTo(Stream.Null)`, 1 MiB | 7.58 ms (7.53-7.65) | 7.47-7.84 ms | 131.9 MiB/s | 2,389 bytes |
| Encrypted `WriteTo(Stream.Null)`, 1 MiB | 45.73 ms (45.14-45.92) | 44.59-50.73 ms | 21.9 MiB/s | 2,462 bytes |
| Signed in-memory `Build`, 1 MiB | 10.42 ms (10.23-12.32) | 9.86-14.74 ms | 96.0 MiB/s | 2,100,486 bytes |
| Fully encrypted in-memory `Build`, 1 MiB | 50.39 ms (49.15-53.30) | 48.19-122.91 ms | 19.8 MiB/s | 2,100,608 bytes |

A sampled profile of the mixed-operation run showed the HEX reader's separate
`IsHex` pass among its CPU samples. That pass duplicated validation already
performed by `Convert.FromHexString`; removing it preserves rejection of
non-hex data. The same benchmark runner was used for three-process baseline and
optimized runs. The baseline reader is the version at base revision `d255a64`;
only the reader source differed between runs; the benchmark source listed above
and Release configuration were identical:

| HEX reader version | Reader source SHA-256 | Median of process medians (range) | Full sample range | Throughput |
| --- | --- | ---: | ---: | ---: |
| Duplicate `IsHex` pre-scan | `588bbace8a6e8e94ba0d59633cb25f891b919c9d079ce96ddb1f6ddf4b87cc09` | 40.12 ms (39.99-40.41) | 38.68-43.34 ms | 24.9 MiB/s |
| Decoder-only hex validation | `977eec7a737accf6852d306073ae75d6baf03f253294ecb92949189ed24ccc95` | 25.12 ms (24.97-25.65) | 23.63-138.87 ms | 39.8 MiB/s |

The local median latency was 37.4% lower after removing the duplicate pass;
measured allocation remained 3,164,656 bytes per import. Treat this as a
same-host directional comparison, not a cross-platform guarantee or timing
gate. The optimized run's full sample range includes substantial outliers.
The CPU profile used `dotnet-trace` 10.0.750501 with runtime sampled-thread
time; its top-method report combines all benchmark scenarios and is not a
per-operation CPU breakdown. The trace was diagnostic only and was not retained.

## Limits

- These results measure managed allocations on this runtime and machine; they
  do not measure peak process memory, GC pauses, latency under concurrency, or
  behavior on other operating systems and runtimes.
- The benchmark utility is exploratory and non-gating. It does not measure
  peak process memory, disk-write throughput, concurrent load, or hardware
  behavior; no timing threshold is asserted.
- All throughput runs were on one Linux ARM64 host. The results are not a
  cross-platform baseline or a guarantee of performance on another machine.
- These checks do not establish full SUF2 conformance, product readiness, or
  hardware performance.

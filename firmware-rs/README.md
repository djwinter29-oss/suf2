# SUF2 Rust firmware authentication library

A portable, heap-free Rust library for authenticating SUF2 firmware updates,
with platform-supplied cryptography and key storage. It mirrors the
C firmware authentication library in [`firmware/suf2/`](../firmware/suf2/). It is a second,
independent implementation of the same contract, not a replacement for the C
code, not a complete bootloader or a hardware root of trust.

Status: the library passes the shared test vectors on a host with real
cryptography (see [Testing](#testing)). Some board demos under
[`boards/`](boards/README.md) have functional hardware tests and the others are
build-verified only; that page lists which, with links to the test records.
Nothing has had an independent security review. The hardware tests are
functional checks on one board each, not product validation. Host results and
builds are not hardware evidence.

## Layout

The portable crate is published as
[`suf2`](https://crates.io/crates/suf2); see its
[crate README](suf2/README.md) and [API documentation](https://docs.rs/suf2)
for dependency usage and integration boundaries.
Board demos and crypto providers are not included in the crate.

Published crate versions come from the final SUF2 release tag: `v1.2.3`
publishes `suf2` version `1.2.3`. The checked-in workspace version is a local
development value; the release workflow stages a separate manifest rather than
editing it. See the [release guide](../docs/deployment/releasing.md#rust-crate-publishing).

| Path | Purpose |
| --- | --- |
| [`suf2/`](suf2/) | `suf2`: block sessions, manifest verification, region hashing and the virtual FAT16 drive. `no_std`, no heap, no dependencies. |
| [`boards/`](boards/README.md) | Rust board demos (separate workspace). RP2040, RP2350, STM32H753 and Black Pill loader and blink apps, plus an ESP32-S3 blink app and a Rust boot check linked into the IDF bootloader (own workspace). |
| [`../tests/firmware/rust/`](../tests/firmware/rust/) | Runs the frozen [shared vectors](../tests/firmware/vectors/dashboard.json) through the library. |
| [`../tools/firmware/rust-build.sh`](../tools/firmware/rust-build.sh), [`rust-flash.sh`](../tools/firmware/rust-flash.sh) | Build the board demos into `build/rust-<board>/` and flash them, with the options of the C `build.sh` and `flash.sh`. |

## Mapping from the C API

Module names follow the C headers, and validation order, limits and numeric
result codes are the same. The format itself is defined only by the
[specification](../docs/spec/suf2-specification.md).

| C | Rust |
| --- | --- |
| `suf2_status_t`, `suf2_status_name` | `Status`, `status_name`; success is `Ok(())` |
| `suf2_session_process` and its result enum | `PackageCryptoSession::process`: `Ok(Some(metadata))` is ready, `Ok(None)` is ignored, `Err(SessionError)` is a failure |
| `suf2_manifest_verify` and its result enum | `manifest::verify` returning `VerifiedManifest` or `ManifestError` |
| `suf2_region_*` | `Region`: `init`, `update`, `finish(Some(&mut digest))`, or `finish(None)` to cancel |
| `suf2_disk_*` and the config callbacks | `Disk` with a `DiskRenderer` trait |
| `port/*.h` link-time functions | `CryptoPort`, `KeyPort` and `DiskWritePort` traits |
| `SUF2_MAX_REGIONS` build option | Fixed `MAX_REGIONS` constant of 4 |

Error enums keep the C numeric values through `code()`. The C session value
`REJECTED` (2) is unused there and has no Rust variant.

### Deliberate differences

- **One-shot GCM.** The C crypto port decrypts with start, update and finish.
  `CryptoPort::gcm_decrypt` is a single call, because the core only decrypts
  one block of at most 432 bytes and some Rust backends cannot stream. The tag
  is verified before plaintext is released.
- **Typed contexts.** SHA-256 contexts are an associated type owned by the
  caller, so there are no storage-size macros.
- **Plaintext and metadata outputs** are returned or written only on success,
  as in C. This is why `decrypt` uses a scratch buffer.
- **Two error vocabularies.** Crypto and disk ports return `Status`; key
  lookup returns `KeyError`, as the C key port has its own result enum.
- **Fixed `MAX_REGIONS` of 4.** The C `SUF2_MAX_REGIONS` option has no Rust
  equivalent; edit the constant to change it.

### Stability and scope

The crate is pre-1.0 and its API may change. The minimum supported Rust
version is the workspace `rust-version`. Secrets are cleared with a volatile
write and compared in constant time by local helpers in `common.rs`; both are
unreviewed.

Stack use depends on the port types, so it is measured per board. For the RP2040
loader, `RUSTC_BOOTSTRAP=1 RUSTFLAGS="-Z emit-stack-sizes"` gives per-function frames
in the `.stack_sizes` section. The entry function, with the receiver inlined,
has a 38 KB frame (mostly the session and journal buffers). The deepest P-256
verify path adds about 5 KB of frames. Treat this as a frame-size estimate, not
a call-graph bound, taken once and not enforced in CI. The other boards have not
been measured.

## Testing

```sh
tests/runner/run_rust_tests.sh
```

This needs `cargo`. It runs the crate unit tests, which use mock ports, and the
conformance crate, which runs every vector with real AES-GCM and ECDSA P-256.
Vectors with more regions than `MAX_REGIONS` must be refused. The conformance
crate also checks the rendered virtual drive with `fsck.fat` when installed,
survives bit-flipped blocks, and, when `cmake` and the pinned Mbed TLS are
present, runs `differential.py`: it feeds thousands of mutated packages to the
Rust and C verifiers and fails if their accept/reject decisions differ.

Unit tests alone cover about 93% of the receiver's lines
(`cargo llvm-cov -p suf2`, measured once; not enforced in CI). The code
is formatted with `cargo fmt` and is clean under `cargo clippy`; the runner enforces both.

The core has also been built for `thumbv7em-none-eabihf` to confirm it is
`no_std`; that proves only that it compiles.

## Building a loader

A Rust loader provides the three ports, collects and de-duplicates blocks,
verifies the manifest and every region digest, and writes flash only after
that. Follow the [platform integration guide](../docs/implementers/platform-integration.md)
and the [C authentication library guide](../firmware/suf2/README.md#apis-and-integration); the
responsibilities are the same.

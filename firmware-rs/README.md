# SUF2 Rust firmware authentication library

The `suf2` crate helps a bootloader authenticate firmware updates and check
installed bytes against a signed manifest. It is `no_std`, heap-free and
dependency-free, with cryptography and key storage supplied by your platform.
It provides block processing, manifest verification, exact-length region
hashing and a virtual FAT16 drive.

It is a separate implementation of the same contract as the
[C firmware authentication library](../firmware/suf2/README.md), not a
replacement for it. Neither library is a complete bootloader or a hardware
root of trust.

## Quick start

Add the published library to your application:

```toml
[dependencies]
suf2 = "0.1.0"
```

Provide your platform's crypto and key ports, then follow the
[crate guide](suf2/README.md) for usage examples and the
[API documentation](https://docs.rs/suf2) for processing and verification.
To start from working hardware examples, use the
[board guides](boards/README.md).

## Working from the repository

| If you want to... | Start here |
| --- | --- |
| Use the library | [Crate guide](suf2/README.md), [crates.io](https://crates.io/crates/suf2) and [API documentation](https://docs.rs/suf2) |
| Implement crypto and key access | [Crypto port](suf2/src/port/crypto.rs) and [key port](suf2/src/port/key.rs) |
| Adapt a board demo | [Board guides](boards/README.md) and [platform integration](../docs/implementers/platform-integration.md) |
| Compare the C and Rust APIs | [Mapping below](#mapping-from-the-c-api) |
| Run library checks | [Testing](#testing) |
| Publish a version | [Rust crate publishing](../docs/deployment/releasing.md#rust-crate-publishing) |
| Review evidence and limitations | [Support and validation](../docs/project/support-and-validation.md) |

## Integration boundary

Implement `CryptoPort` and `KeyPort` using an established
cryptographic library or compatible platform service. The optional disk
integration uses `DiskWritePort`. No crypto provider or board-specific driver
is bundled with the crate.

Processed plaintext remains provisional until the complete manifest, local
policy, reception coverage and every stored region digest have been checked.
Your integration must collect blocks, detect conflicting duplicates, check
destinations, manage flash writes and commit durably. It also needs recovery
and verification on every boot, with the loader, keys and boot policy protected.

Provisional flash writes are permitted only under the specification's storage
and recovery requirements; they do not authorize boot. See the
[platform integration guide](../docs/implementers/platform-integration.md)
for the board-specific responsibilities.

Master keys may reside in hardware, but the current key port returns derived
package keys as bytes, not opaque AES key handles. See the
[crate guide](suf2/README.md#what-your-bootloader-still-needs-to-do) for the contract and
the [specification](../docs/spec/suf2-specification.md) for required outcomes.

## Testing

From the repository root:

```sh
tests/runner/run_rust_tests.sh
```

The runner needs `cargo`. It runs:

- Unit tests with mock ports and the crate's documentation example.
- Shared vectors with real AES-GCM and ECDSA P-256 through a test-only port.
- Formatting and Clippy when those components are installed.
- A release build of the portable library.
- FAT16 consistency with `fsck.fat` when available.
- C/Rust accept/reject agreement on mutated packages when CMake and the pinned
  Mbed TLS sources are available.

Unit tests alone covered about 93% of the library's lines in a one-time
measurement, not enforced in CI. To measure again, run `cargo llvm-cov -p suf2`
from `firmware-rs/`.

These are library checks, not hardware or full-conformance evidence. The
[board guide](boards/README.md) links the limited functional hardware records;
[support and validation](../docs/project/support-and-validation.md) summarizes
the remaining gaps. SUF2 has not had an independent security review.

## Compatibility and releases

The crate is pre-1.0 and its API may change. Its minimum supported Rust version
is declared by `rust-version` in the [workspace manifest](Cargo.toml).
Automated publication uses the final SUF2 release tag's version; the
checked-in workspace version is a development value.

Crate API versions and wire-format compatibility are distinct. See the
[specification](../docs/spec/suf2-specification.md) for the format and the
[release guide](../docs/deployment/releasing.md#rust-crate-publishing) for
publication.

## Layout

The portable library and the board demos are separate Cargo workspaces.
Board demos and crypto providers are not included in the published crate.

| Path | Purpose |
| --- | --- |
| [`suf2/`](suf2/) | The published library and its unit tests. |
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
  one bounded block and some Rust backends cannot stream. The tag
  is verified before plaintext is released.
- **Typed contexts.** SHA-256 contexts are an associated type owned by the
  caller, so there are no storage-size macros.
- **Plaintext and metadata outputs** are returned or written only on success,
  as in C. This is why `decrypt` uses a scratch buffer.
- **Two error vocabularies.** Crypto and disk ports return `Status`; key
  lookup returns `KeyError`, as the C key port has its own result enum.
- **Fixed `MAX_REGIONS` of 4.** The C `SUF2_MAX_REGIONS` option has no Rust
  equivalent; edit the constant to change it.

Secrets are cleared with a volatile write and compared in constant time by
local helpers in [`common.rs`](suf2/src/common.rs); both are unreviewed.

## Resource considerations

The portable library does not allocate, but stack use depends on the platform
and crypto-port types. Measure the complete integration on each target.

For the RP2040 loader, `RUSTC_BOOTSTRAP=1 RUSTFLAGS="-Z emit-stack-sizes"` gives per-function frames
in the `.stack_sizes` section. The entry function, with the receiver inlined,
has a 38 KB frame (mostly the session and journal buffers). The deepest P-256
verify path adds about 5 KB of frames. Treat this as a frame-size estimate, not
a call-graph bound, taken once and not enforced in CI. The other boards have not
been measured.

The core has also been built for `thumbv7em-none-eabihf` to confirm it is
`no_std`; that proves only that it compiles.

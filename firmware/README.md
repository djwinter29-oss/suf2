# SUF2 firmware

> **Status: prototype.** The portable library is tested on the host; demo
> bootloaders cross-build but have not been tried on real boards. Do not ship
> them in products.

The [specification](../docs/spec/suf2-specification.md) owns the wire format,
cryptographic construction and receiver requirements. See
[prototype support](../docs/project/implementation-status.md) for what the current implementation
does and what remains unverified.

Two receive strategies share one core. RP2, STM32H753 and Black Pill
**program image blocks into flash as they arrive**; H753 uses a one-sector RAM
cache, while Black Pill programs bounded words directly to avoid a sector-sized
buffer. ESP32-S3 **buffers the plaintext candidate image in PSRAM, verifies it,
then writes flash**. Automated checks exercise the portable library, not demo
installation or boot flow. Bootloader runtime validation is manual on real
hardware; cross-builds do not establish conformance or hardware security.

This folder holds the device side of SUF2: a portable verifier library and
USB loaders for Raspberry Pi RP2040/RP2350, STM32H753 (NUCLEO-H753ZI), the
experimental WeAct STM32F411CEU6 Black Pill port and ESP32-S3.

```
firmware/
├── suf2/                 portable C library: blocks, manifests and optional disk
│   ├── include/
│   │   ├── suf2/         public firmware APIs and shared opaque types
│   │   └── port/         integration-provided crypto, key and write contracts
│   ├── src/              private implementation
│   │   ├── suf2_session.c  block processing and package crypto state
│   │   ├── suf2_manifest.c manifest authentication and borrowed views
│   │   ├── suf2_region.c   incremental exact-length plaintext hashing
│   │   ├── suf2_status.c   shared status names
│   │   ├── suf2_disk.c     generated FAT16 reads
│   │   └── suf2_common.h, suf2_format.h private helpers and format constants
│   └── tests/            flat Ceedling tests matching portable source filenames
├── boards/
│   ├── rp2/              one CMake project for both Raspberry Pi chips
│   │   ├── suf2-boot/    bootloader and ports
│   │   └── blink/        example application
│   ├── stm32h7/          register-level STM32H753 port reusing RP2 update/USB glue
│   │   ├── suf2-boot/    bootloader, flash store and handoff
│   │   └── blink/        example application
│   ├── blackpill/        STM32F411 port with direct word programming and shared boot flow
│   │   ├── suf2-boot/    bootloader, flash store and handoff
│   │   └── blink/        example application
│   └── esp32s3/          shared ESP-IDF configuration and partition layout
│       ├── suf2-boot/    custom second-stage bootloader, USB recovery app and ports
│       └── blink/        native ESP-IDF example application
└── lib/                  downloaded on demand: pico-sdk, mbedtls, esp-idf, tinyusb,
                          CMSIS_5, cmsis_device_h7 and cmsis_device_f4
```

Each demo bootloader keeps implementation files, private headers and ports
under `suf2-boot/src/`. Example applications live in the board's `blink/` folder.
Project CMake entry points and guides stay at the top level. System-level checks
live in the repository's [tests/firmware/](../tests/firmware/): native crypto,
independent consumers, package-byte verification, fuzzing, vectors and resource
probes. These do not compile the demos' receiver, storage, USB or boot-flow
sources. Hardware validation belongs to board and product integrators.

## Getting the libraries

The libraries are pinned to exact commits in
[suf2_dependencies.cmake](boards/cmake/suf2_dependencies.cmake) and are
downloaded into the Git-ignored [lib/](lib/README.md) folder when a project's
CMake configuration first needs them, so each demo fetches only its own sources.
To prefetch some manually:

```sh
cmake -DSUF2_FETCH="pico-sdk;mbedtls" -P firmware/boards/cmake/suf2_dependencies.cmake
```

You also need CMake 3.13 or newer, Ninja or Make, Python 3.10 or newer with
`cryptography`, a host C compiler for the tests and `arm-none-eabi-gcc` for
the RP2 and STM32 boards. The [STM32H7 guide](boards/stm32h7/README.md) and
[Black Pill guide](boards/blackpill/README.md) cover their CMSIS sources and
ST-LINK programming. ESP32-S3 setup is described below. Ceedling unit tests
also need Ruby.

## The library

The [public headers](suf2/include/suf2/) expose block processing, manifest
authentication, incremental region hashing and the optional FAT16 reader.
`suf2.h` includes these APIs, not the backend contracts.
The [port headers](suf2/include/port/) declare integration-provided
crypto, key and disk-write operations. Include them directly in the matching
`*_port.c` adapters, not application logic or ordinary API headers. The library
implementation and its provider tests necessarily include these contracts too.
Shared opaque hash storage lives in `suf2_types.h` so the region API does not
expose raw provider operations. Context-size overrides must still agree across
the library, provider and callers.

- `suf2_session_process` takes a caller-owned package crypto context, trusted
  per-call block policy, packet, plaintext buffer, and metadata output. It
  authenticates encrypted content before publishing plaintext. Family, block
  and fragment limits, and image encryption requirements are explicit policy
  inputs. Rejection results identify the failure; ignored or rejected input
  leaves the output buffers unchanged.
- `suf2_manifest_verify` takes the exact assembled manifest and trusted manifest
  policy. It authenticates the signature and returns borrowed creator,
  timestamp, and region views only on success. Use
  `suf2_manifest_region_start`, `suf2_manifest_region_length` and
  `suf2_manifest_region_digest` for region fields without copying or repeating
  wire offsets. Keep the signed backing buffer unchanged while using the views;
  the accessors do not authenticate arbitrary bytes or authorize destinations.
- The integration implements `suf2_get_public_key` and
  `suf2_get_encryption_key`, selecting only locally authorized keys. Master keys
  remain in that backend; the second operation returns a derived package key.
  Crypto primitives are supplied through the
  [crypto port contract](suf2/include/port/suf2_crypto_port.h).

The [region API](suf2/include/suf2/suf2_region.h) provides
`suf2_region_init`, `suf2_region_update` and `suf2_region_finish`.
Initialize with the exact validated region length, feed consecutive plaintext
chunks, then request the digest. Short or excess input and provider failures
never publish a digest. Finish with a NULL digest to cancel after a storage
read failure and release provider resources. The caller-owned context must stay
at the same address until it is finished or cancelled.
The integration still validates the signed table and storage mapping, reads
the bytes and compares the result with the authenticated region digest.
The [specification](../docs/spec/suf2-specification.md#71-whole-image-authorization)
defines region hashes over plaintext only; addresses and lengths are bound
by the signed manifest, not appended to region hash input.

Collection, duplicate detection, destination authorization, complete coverage,
storage reads, digest comparison, installation, journaling, and per-boot checks
are bootloader responsibilities, not SUF2 library APIs. The [RP2 demo](boards/rp2/suf2-boot/)
streams candidate bytes into its application slot; the
[ESP32-S3 demo](boards/esp32s3/suf2-boot/) collects its candidate in PSRAM before
installation. The STM32H7 and Black Pill demos reuse RP2 receiver and USB
glue, with a shared STM32-specific main flow and board-specific flash stores.
This remains demo orchestration, not a general bootloader library or public
SUF2 API. Their local types and callbacks are not alternate SUF2 contracts.

RP2 bundles one verification public key and at most one master key. Its
[key port](boards/rp2/suf2-boot/src/port/suf2_key_port.c) directly checks the requested
ID against that single entry; key tables are not part of its receiver/image
policy. Slot zero is internal, not a permitted wire ID. The
[native key provider](../tests/firmware/native/key_port.c) is test-only.

Both demos' public-key getters select the authorized bundled bytes without
repeating P-256 point validation. Their crypto backends reject invalid points
during signature verification. Protection of the loader, recovery stages,
bundled keys and policy belongs to the platform, not key lookup or a generic
CRC/SHA self-check. These demos do not provision hardware trust; see the
[platform requirements](../docs/implementers/platform-integration.md).
ESP32-S3 retains its own key-table backend.

The demo receiver configuration supplies a receipt bitmap and one compact block
descriptor per configured package block. Duplicate identity uses authenticated
readback rather than retaining a digest for every block: image bytes must stay
readable and unchanged in staging, while manifest fragments remain in session
memory. This removes about 131 KiB of fingerprints for the configured
4,200-block profile;
it does not remove the need for stable staging reads. The RP2 and ESP32-S3
examples explicitly cap reception at 4,200 blocks. Their descriptor arrays
occupy 33,600 bytes and the bitmap 525 bytes; RP2 keeps these in static RAM and
ESP32-S3 allocates them in PSRAM alongside its plaintext image cache. The RP2
build can override the cap with `SUF2_MAX_PACKAGE_BLOCKS`. A profile with a
different image size or producer blockization must choose and validate its own
limit.

Demo collection state and block descriptors are ordinary private structures,
not opaque contexts copied on every operation. Image checks use the SUF2 API's
authenticated borrowed region views directly; they do not decode another
manifest representation. Keep the signed backing bytes unchanged until all
checks, installation and commit operations using those views finish.
Both demos use the region API for the actual hash calculation while retaining
their own storage-read loops and authenticated digest comparisons.
The receivers prepare their trusted `suf2_block_policy_t` once at initialization
and pass it directly to `suf2_session_process`. Compact block descriptors retain
the API's content kind without introducing a second block-type enumeration.

Each demo finalizes a complete collection in one operation. It authenticates
the manifest once, checks exact coverage and staged region digests, then hashes
the installed regions against the same authenticated views before journaling.
ESP32-S3 copies its PSRAM candidate only after checking its destination map.
The RP2 and STM32 main loops, and the ESP32-S3 mutex, keep session state stable
during finalization. Pending-journal recovery and every boot still perform
fresh manifest authentication and installed-image hashing.
The region limit is a shared compile-time implementation bound, not a
wire-format maximum. The CMake targets are
`suf2_core` and `suf2_disk`; the `suf2` interface target links both. The
demo sources are compiled directly into their respective executables.
Configuring `firmware/suf2` directly builds only the portable libraries; it
does not load system tests, demo sources, Python or a crypto provider.

The old SUF2 receiver, combined image verifier, store, decoded-manifest parser,
and policy/target APIs have been removed. Bootloader integrations provide their
own orchestration; they may use the demos as examples but must not skip
coverage, image hashing, destination checks, or authentication.

- The private [RP2 flash store](boards/rp2/suf2-boot/src/storage/flash_store.c) and
  [ESP32-S3 flash store](boards/esp32s3/suf2-boot/src/storage/flash_store.c) implement
  retained-manifest journaling and commit. These prototypes support 4 KiB erase sectors
  and 256-byte programming units. RP2 directly uses its fixed, compile-time
  checked flash layout and streams into the application slot. ESP32-S3 verifies
  the PSRAM candidate before invalidating eligibility and copying to its fixed
  application partition. Neither demo exposes a generic storage configuration.
  Sector updates preserve bytes outside signed regions.
- [suf2_disk.h](suf2/include/suf2/suf2_disk.h): virtual FAT16 drive with
  `INDEX.HTM`, `INFO_SUF2.TXT` and `STATUS.TXT`. Opening `INDEX.HTM` redirects
  to the SUF2 GitHub repository, with a clickable link as a fallback.
  `INFO_SUF2.TXT` uses a fixed VFAT long-name entry and the short alias
  `INFO_S~1.TXT`. The library implements initialization and generated reads;
  provide the two text renderers for information and status. It does not
  buffer host writes or dispatch receiver blocks. The demo status renderers
  space-pad to a fixed length of 511 bytes with the default scratch capacity,
  so changing counters and errors do not change the directory's file size.
  With smaller scratch, the fixed length is the scratch capacity minus one.
  Both information and status renderers report insufficient capacity as a
  read error rather than accepting truncated text.

  To replace only `INFO_SUF2.TXT` with fixed instructions, define this macro in
  a project configuration header preincluded when compiling the disk library:

  ```c
  #define SUF2_DISK_INFO_TEXT "My device updater\r\nCopy a signed .suf2 file here.\r\n"
  ```

  Leave it undefined to retain the current information renderer and content.
  When defined, the literal replaces that renderer, which may be `NULL`.
  The message may be empty or contain up to 4096 bytes, excluding its terminating
  NUL; larger messages fail compilation. Static messages do not use the text
  scratch buffer. `STATUS.TXT` still requires its renderer, and `INDEX.HTM`
  keeps its existing project link. For a CMake consumer, the equivalent is:

  ```cmake
  target_compile_definitions(suf2_disk PRIVATE
      "SUF2_DISK_INFO_TEXT=\"My device updater\\r\\n\"")
  ```
- [suf2_disk_port.h](suf2/include/port/suf2_disk_port.h): host-write contract
  implemented by the bootloader, not linked from the portable disk library.
  The RP2 and ESP32-S3 USB integrations own partial-sector buffers and forward
  complete sectors to their receiver. Their writes must be in order without
  interleaving; invalid ordering is reported as a transport failure.

These headers contain no platform, TinyUSB or Mbed TLS headers. The store and
disk reader must be initialized before use, and calls on each context must be
serialized. The disk reader does not require a write-port implementation or
crypto backend. For drag-and-drop updates, the USB integration still
advertises a writable volume; successful host writes report consumption, not
package acceptance or installation. Filesystem writes are not persisted by
the generated read view.

### Build configuration and compatibility

[suf2_build_config.h](suf2/include/suf2/suf2_build_config.h) owns the public
storage capacities and implementation limits.
[suf2_build_config.cmake](suf2/suf2_build_config.cmake) exports the selected
definitions through `suf2_build_options`. CMake callers linking `suf2`,
`suf2_core` or `suf2_disk` inherit them; crypto-provider targets must also link
`suf2_build_options`. Integrations compiling core sources directly, such as
ESP-IDF components, apply the same `suf2_apply_build_config` helper to their
component target.

Set overrides once at configure time, not independently on source files.
SHA/GCM storage must meet the provider's size and alignment requirements;
the example providers enforce their requirements at compile time. Non-CMake
builds must supply identical definitions to the core, provider and callers.
Rebuild all three when changing configuration. Context-size changes affect
public layouts; differently configured objects are not binary-compatible.

The default region limit of four keeps the demos' retained-manifest storage
and policy small. It is a prototype resource choice, not an authentication
rule or a format cap. The borrowed-view verifier does not allocate a decoded
table proportional to this limit. Raising it also requires adequate caller
manifest/fragment storage and destination policy; it does not authorize
additional destinations. The eight-region system fixture tests an enlarged
configuration without changing the wire interpretation.

The default disk scratch remains unchanged. The independent consumer checks
exercise a smaller 128-byte scratch configuration, including its maximum
accepted text length and truncation rejection. This is not evidence that the
demo renderers fit that capacity. Choose a smaller value only after measuring
both renderers' longest output, and retain their stable-length contract.

These remain prototype source APIs, not a frozen binary ABI or an installed
library package. Release notes must identify API changes and the matching
format/provider configuration; consumers rebuild from matching sources.
The region accessors are additive APIs; borrowed-view ownership and all
existing verification requirements remain unchanged.
Before promising a stable API, record its compatibility policy and test its
supported configurations. During prototype stabilization:

- The supported source set is one repository revision with matching core,
  provider and caller configuration. No cross-revision binary ABI is promised.
- Preserve existing numeric diagnostics and existing successful-call ownership
  and failure-output contracts. Additive APIs must retain existing behavior.
- Any intentional source/behavior break needs an explicit release-note migration
  entry and consumer checks for the replacement contract before release.
- Keep integration-only diagnostics out of new library APIs. Moving the existing
  compatibility values into demo-owned enums is deferred to an explicitly
  breaking API release with conversion guidance, not an incidental cleanup.

The shared `suf2_status_t` retains historical demo
diagnostics to avoid breaking existing integrations. Session and manifest
results remain module-specific; new collection/storage diagnostics belong to
the integration, not the shared enum. No diagnostic or configuration option
disables authentication.

### Resource evidence and remaining platform gates

The core imports no heap operations in the measured native/RP2 archives.
That does not make its providers heap-free: the sampled Mbed TLS backend
allocates during GCM and P-256 operations. Stack frames, provider allocations,
caller buffers, reception metadata and interrupt/task overhead are separate
parts of the budget.

Generate current compiler/layout evidence with:

```sh
tools/firmware/build.sh all -- -DSUF2_REPORT_STACK_USAGE=ON \
    -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
python3 tests/firmware/resources/suf2_resources.py build/rp2040
python3 tests/firmware/resources/suf2_resources.py build/rp2350
python3 tests/firmware/resources/suf2_resources.py build/esp32s3/suf2-boot
```

The reporter uses current compilation databases to exclude stale objects,
identifies the actual compiler and optimization flags, and reports the ESP
recovery and second-stage images separately. Section sizes describe linked
static storage, not runtime RAM peaks. The explicit-source ESP build has no
separate core archive, so its report does not claim an archive-level heap check.
CI retains these reports and native allocator samples.

One local development-key build snapshot used GCC 14.2.0 (native), Arm GCC
14.2.1 (RP2) and Xtensa GCC 14.2.0 (ESP32-S3), all with actual `-Os` flags.
These are compiler observations, not supported product budgets:

| Image | Session / manifest partial direct-chain bytes | Unresolved calls, respectively | Linked data+BSS bytes |
| --- | ---: | ---: | ---: |
| Native test build | 1,712 / 2,688 | 6 / 10 | Not reported |
| RP2040 loader | 2,040 / 1,416 | 5 / 10 | 60,908 |
| RP2350 loader | 2,008 / 1,352 | 4 / 8 | 61,388 |
| ESP32-S3 recovery | 1,712 / 624 | 16 / 18 | 23,668 |
| ESP32-S3 second stage | Not linked / 1,232 | Not applicable / 7 | 4,424 |

The same snapshot measured session storage at 64 bytes; SHA/region storage
at 128/144 bytes except recovery's 256/272; and GCM storage at 512 bytes.
Disk storage was 4,632 bytes on native and 4,620 on the targets, with the
default scratch. A layout probe does not prove every measured type is linked
or allocated by an image.

The native requested-allocation sample measured SHA at zero, GCM at a
288-byte peak with one allocation, and P-256 at a 1,456-byte peak across
5,016 allocation calls in the sampled valid/invalid verification sequence.
No wrapped requested bytes remained afterward. These values exclude allocator
metadata and do not describe the ROM provider. ESP data+BSS totals also
exclude IRAM, reservations, task stacks and runtime heap.

Direct-call stack estimates include known compiler-reported frames only.
Unresolved calls, indirect calls, ROM/libc routines, recursion and nonstatic
frames prevent treating them as whole-system bounds. Native allocator samples
measure requested bytes, not allocator metadata or MCU-provider peaks.
Measure actual task/interrupt stack high-water marks, allocation peaks and
recovery behavior on the target before accepting a product RAM budget.

The native CI `MinSizeRel` profile now enforces regression ceilings of 2048
bytes per static core frame and 4800 bytes for `suf2_disk_t`:

```sh
python3 tests/firmware/resources/suf2_resources.py build/tests-firmware \
    --max-core-frame 2048 --max-disk-bytes 4800
```

These are conservative growth guardrails above the observed default-profile
sizes, not MCU stack allocations or complete RAM budgets. Reports retain the
compiler, flags, layouts and selected limits. Missing measurement evidence,
nonstatic core frames and exceeded limits fail explicitly. Review a compiler or
configuration change before adjusting a ceiling; do not silently raise it to
make CI pass.

Product qualification remains open until the integration owner records its
board/provider/configuration, chosen stack/heap/static-RAM ceilings, and manual
measurements at maximum supported reception load. Include caller buffers,
receipt/duplicate metadata, task and interrupt nesting, provider allocation
peaks, boot verification and recovery paths. Record measured peaks and margin
against each ceiling. An absent measurement is **Not run**, not a zero budget.
Do not treat these native regression ceilings as supported board budgets.

No signed-only build profile is added: local rejection of encrypted input does
not remove GCM code or provider requirements from the normal block-processing
object. The evidence supports keeping the existing build and making disk
scratch optional, not introducing another crypto configuration. A dedicated
signed-only build would need explicit encrypted-input rejection and its own
provider/link/test contract before being offered.

### Qualifying a crypto provider

The reusable [provider checks](../tests/firmware/native/provider_checks.cmake)
link the selected provider directly, rather than inheriting the demo backend
through `suf2_core`. In a native test project that has added the SUF2 library,
enabled testing and defined its provider target:

```cmake
include(path/to/suf2/tests/firmware/native/provider_checks.cmake)
suf2_add_provider_checks(my_crypto_checks my_crypto_port)
```

The provider target must implement the crypto-port contract and use the same
build options. The helper supplies the public region API implementation and
registers a uniquely named CTest check. It reuses the frozen signature, SHA
known answer, split/tail GCM checks, invalid-point/tag cases and repeated
cleanup checks without linking another backend. Linux allocation sampling
under `SUF2_REPORT_STACK_USAGE` wraps `calloc`/`free`; providers using other
allocation APIs need their own peak/leak measurement. These native tests do
not qualify a ROM/hardware provider or replace manual target checks.

### Documenting the SUF2 C code

This convention applies to the portable SUF2 library's public headers in
`suf2/include/suf2/` and its private implementation in `suf2/src/`; it does not
prescribe comment style for board, host, or other firmware APIs. Document
public declarations as caller-facing contracts. Also document private source
functions, types, and non-obvious constants so the implementation's invariants
and data flow can be followed without treating internals as public API. Give
each function a concise `@brief`, and describe its parameters, return status,
units, bounds, ownership, side effects, and relevant ordering requirements.
Describe structure members and enum values beside their declarations. State
whether a condition is checked by the library or is a caller obligation. Keep
comments next to the code, and link to the specification for wire-format rules
instead of duplicating them.

Use this shape for functions and callbacks:

```c
/**
 * @brief Short statement of the operation.
 * @param value Meaning, units and valid range.
 * @return Success result and conditions that produce an error.
 */
```

For members and enumerators, use a short Doxygen `/**< ... */` comment beside
the declaration. The public disk API in
[suf2_disk.h](suf2/include/suf2/suf2_disk.h) is an example of documenting
callback contracts, state ownership and transfer behavior.

The portable core declares the crypto contract but provides no cryptographic
implementation or Mbed TLS dependency. Each platform integrator must select
and link a provider, then supply the contract functions by adapting a
maintained crypto library, a platform ROM service, or hardware acceleration
where available. If writing the adapter, use an established cryptographic
implementation rather than custom primitives. The [RP2 example port](boards/rp2/suf2-boot/src/port/README.md)
shows one Mbed TLS adapter; the ESP32-S3 bootloader uses ROM SHA and
micro-ecc. These are examples, not required providers. Native tests reuse the
RP2 example's crypto port.

Both demos require a signed manifest for every package. With a provisioned
master key, they also accept encrypted packages: the library derives the
package key once per session and checks each block's GCM tag before publishing
plaintext. The bootloader checks the manifest signature, complete coverage,
every region digest and its local product, family, address, size and region
policy before accepting the candidate, even when the manifest arrives last.
Every boot re-checks the signature and installed region digests without an AES
key. This is transport encryption, not encryption at rest, and no encrypted
conformance is claimed. The Python and .NET CLIs and dashboard
produce current-profile packages. Older
experimental package profiles remain incompatible with these demos.

### Unit tests with Ceedling

The [Ceedling project](suf2/project.yml) uses Unity assertions and CMock for
the crypto contract. It runs on the host without Pico SDK, Mbed TLS, hardware,
or signing keys. Ceedling is intentionally unpinned; there is no Bundler setup.

Install Ruby 3.3, then install or update to the latest Ceedling release:

```sh
gem install ceedling --no-document
```

The runner uses the latest installed Ceedling gem through Ruby, without requiring
the `ceedling` executable on `PATH`. Re-run the install command to update locally;
CI installs the latest release on each run. Test runs do not automatically
download or update dependencies.

From the repository root:

```sh
tests/runner/run_unit_tests.sh                              # portable source tests
tests/runner/run_unit_tests.sh test:suf2_session             # one source module
tests/runner/run_unit_tests.sh clobber                       # clear portable test outputs
tools/firmware/build.sh --test-only                           # portable Ceedling + library system checks
```

Only Ceedling tests of portable sources live directly in [suf2/tests/](suf2/tests/).
Each C implementation has a matching `test_<source-name>.c`: session,
manifest, region, disk and status. Private headers are exercised through these
modules rather than standalone header test files. Module fixtures and mocks
remain independent; generated runners, mocks and reports stay in the build tree.
Pass multiple `test:<source-name>` tasks to select several modules in one run.
All Bash test entry points live in [tests/runner/](../tests/runner/): the
Ceedling launcher, independent consumer checks, fuzz campaigns and repository
shell validation. Test sources stay grouped by purpose under
[tests/firmware/](../tests/firmware/). The
[vector generator](../tests/firmware/vectors/generate_suf2_vectors.mjs) is an
explicit maintenance tool; normal tests use the frozen fixture. Regenerating
to a scratch output path avoids replacing the committed randomized packages.
Resource probes, allocation instrumentation, reports and reporter tests live
together under [resources/](../tests/firmware/resources/). Build/flash utilities,
key generators and the firmware package producer remain under [tools/](../tools/).
The root test layout is:

```text
tests/
├── runner/
│   ├── run_unit_tests.sh       portable Ceedling launcher
│   ├── check_suf2_library.sh   independent C/C++ consumer checks
│   ├── fuzz_suf2.sh            seeded fuzz campaigns
│   └── syntax-check-shell.sh   repository shell syntax/lint
└── firmware/
    ├── CMakeLists.txt          library system-test project
    ├── consumer/              independent C/C++ consumers
    ├── fuzz/                  fuzz harness and seeds
    ├── native/                real-crypto and package-byte verification
    ├── resources/             layout/allocation probes and resource reporting
    └── vectors/               frozen fixtures and explicit generator
```

Generated mocks, executables and JUnit reports go into ignored
`build/ceedling-suf2/`. The tests exercise manifest authentication and borrowed
outputs, package-key binding, policy checks, crypto-error propagation and
cleanup, exact-length region hashing and virtual-drive reads.

CMock does not verify cryptographic algorithms: the native tests below use
the real Mbed TLS backend. Portable unit and library system checks run in
firmware CI; failures are not silently skipped. There is no retained demo
Ceedling project or host bootloader simulation.

### Native crypto tests

```sh
cmake -S tests/firmware -B build/tests-firmware -G Ninja
cmake --build build/tests-firmware
ctest --test-dir build/tests-firmware --output-on-failure
```

The system project reuses the portable CMake targets and the example Mbed TLS
provider. The `suf2_verify_package` utility processes blocks, authenticates the
assembled manifest and verifies exact region coverage/digests through public
library APIs. It does not emulate flash, journals, installation or boot.
Package files require one block per declared global index and complete,
non-overlapping manifest fragments; this artifact-checking policy is not a
transport receiver's duplicate-handling contract. The requested image window
is checked without rebasing, gap filling or discarding bytes.

Independent C/C++ consumer profiles run separately through
`tests/runner/check_suf2_library.sh`. They also check empty and full-cluster
information overrides, callback precedence and oversized-message rejection.
Board CI retains cross-build,
configuration, partition/size and signed-package checks; none of these prove
hardware runtime behavior. `tests/firmware/verify-build.py --verifier` selects
the native package utility, not a bootloader harness.

### Native sanitizers and fuzzing

The system CMake project can run the native suite with AddressSanitizer and
UndefinedBehaviorSanitizer. The fuzz helper builds Clang targets, checks seed
reachability, then runs crypto and structural campaigns:

```sh
cmake -S tests/firmware -B build/tests-firmware-sanitize \
    -DSUF2_ENABLE_SANITIZERS=ON
cmake --build build/tests-firmware-sanitize
ctest --test-dir build/tests-firmware-sanitize --output-on-failure

tests/runner/fuzz_suf2.sh
```

If the host cannot initialize AddressSanitizer's memory mapping, rerun with
`-DSUF2_SANITIZERS=undefined` and report it as UBSan-only; it is not an
AddressSanitizer result.
The helpers accept the same explicit choice through `SUF2_SANITIZERS`:

```sh
SUF2_SANITIZERS=undefined tests/runner/check_suf2_library.sh
SUF2_SANITIZERS=undefined tests/runner/fuzz_suf2.sh
```

Their default remains ASan+UBSan. They do not silently retry with weaker
instrumentation. Fuzz logs record the selected sanitizers, compiler, bounded
campaign settings, seed reachability and final libFuzzer statistics. They also
record the revision and tracked-file status, including staged and unstaged
changes; the status columns use Git's porcelain format. Release qualification
requires a clean checkout of the recorded revision, not a dirty development
run. ASan's
allocator cannot initialize its requested address space on the current
AArch64 development host with either GCC or Clang; UBSan campaigns are local
evidence, and ASan execution remains a separate environment/CI gate.

### Manual bootloader validation

Test installation and boot behavior only on explicitly authorized development
hardware with a known trusted recovery method. No host simulation substitutes
for these checks. The full checklist below remains incomplete; the
[ESP32-S3 hardware record](../docs/tests/records/2026-12-03-esp32s3-usb-update-hardware.md)
documents a limited signed-only/encrypted install and BOOT-recovery run.
Record the board/chip, SDK/compiler, build configuration, provisioning
assumptions and observed results against the
[platform conformance cases](../docs/spec/conformance.md#6-platform-integration-and-assurance).

- Install an authorized signed package, cold-boot it, and confirm the actual
  application runs only after installed-region verification.
- Check rejection of wrong keys, policy, signatures, tags, incomplete coverage
  and invalid destinations without granting boot eligibility.
- Exercise real USB partial writes, reordering and retransmission; inspect
  excluded flash bytes and short-region sector tails.
- Interrupt collection, programming, journal and commit writes, then test the
  documented recovery/old-image eligibility behavior.
- Corrupt installed image bytes and confirm cold boot refuses them.
- Measure task/interrupt stack high-water marks, provider allocation peaks and
  the configured reception limits.

Do not use these tests to provision irreversible OTP/eFuse settings. Hardware
secure boot and protected keys/policy remain separate integration requirements.

## The RP2 loader

### Building

The quick way:

```sh
tools/firmware/build.sh rp2040          # or rp2350
tools/firmware/build.sh rp2350 --test   # also run library-side regression checks
tools/firmware/build.sh --help
```

It fetches missing dependencies and signs the example app with the published
development key set in [secret/](../secret/README.md). By hand, the same build is:

```sh
cmake -S firmware/boards/rp2 -B build/rp2040 -G Ninja -DSUF2_BOARD=rp2040
cmake --build build/rp2040
```

For RP2350, use the same source folder with `-DSUF2_BOARD=rp2350` and
`-B build/rp2350`. Keep separate build directories for the two chips.
The script accepts `rp2040`, `rp2350`, `stm32h753`, `blackpill`, `esp32s3`, or
`all`; `all` includes ESP32-S3 and requires its installed SDK tools. After upgrading from the old RP2
source folders, use `--clean` on each selected board to recreate its build cache.
The two deployable images are written directly to `build/<board>/`:

| File | What it is |
| --- | --- |
| `rp2040.uf2` or `rp2350.uf2` | the SUF2 loader, for that chip's ROM BOOTSEL drive |
| `stm32h753.bin` | the H753 loader, for ST-LINK/SWD programming at `0x08000000` |
| `blackpill.bin` | the Black Pill loader, for ST-LINK/SWD programming at `0x08000000` |
| `blink.suf2` | the signed example app, for SUF2BOOT |

Linker maps and application ELF/BIN intermediates stay in `suf2-boot/` and
`blink/`; the STM32 loader ELF and BIN are also copied to the build root.
The demo does not generate HEX or disassembly copies. Use `--clean` when
upgrading from the old artifact layout so stale files do not cause confusion.
Direct CMake development builds also select the published signing test key
by default. Set `SUF2_SIGNING_KEY` empty or use `--no-sign` to skip packaging;
this never enables unsigned installation.

The first RP2 configure downloads and builds `picotool`, which the SDK needs to
make `.uf2` files, unless a suitable picotool 2.3 is already installed.

### Trying it

1. Hold BOOTSEL, plug the board in and copy `rp2040.uf2` (or `rp2350.uf2`) to the RPI-RP2
   (or RP2350) drive.
2. With no application installed, the loader shows a drive called
   **SUF2BOOT**. Open `INDEX.HTM` for the SUF2 project page.
   `INFO_SUF2.TXT` lists the product ID, the application address and the
   trusted key IDs. `STATUS.TXT` shows progress and the last error.
3. Copy `blink.suf2` to SUF2BOOT. The loader checks it, installs it, checks
   the installed copy and reboots into it. The LED blinks.
4. Open the board's USB serial port and type `u`. The app reboots into the
   loader, ready for the next update.

[tools/firmware/flash.sh](../tools/firmware/flash.sh) does steps 1 and 3 for you. It waits for the drive to
appear, matching its exact label, and copies the file:

```sh
tools/firmware/flash.sh rp2040 --blink                  # loader by BOOTSEL drive, then blink
tools/firmware/flash.sh rp2350 --method swd --blink     # loader through a Debug Probe (OpenOCD)
tools/firmware/flash.sh rp2040 --method picotool        # loader with picotool
tools/firmware/flash.sh --app-only my_app.suf2          # app only, loader already running
tools/firmware/flash.sh rp2040 --blink --dry-run        # show the commands, write nothing
```

If a package is refused, the LED double-flashes and the drive reappears after
about a second. `STATUS.TXT` says why.

### Keys, product name and family

Development builds trust `secret/signing-public.pem` by default, matching the
published signing private key used by the build script. These public test
credentials are intentionally disclosed and are not suitable for products.

| CMake option | Default | Meaning |
| --- | --- | --- |
| `SUF2_TRUSTED_KEYS` | `1:secret/signing-public.pem` | Exactly one `ID:PATH` entry: a nonzero signing-key ID and a PEM public key or certificate |
| `SUF2_DECRYPTION_KEYS` | `1:secret/master-key.pem` | At most one `ID:PATH` master-key bundle; an explicit empty value provisions none |
| `SUF2_PRODUCT_NAME` | `SUF2RP2040` / `SUF2RP2350` | 1 to 12 printable ASCII characters; must match the packer's product name |
| `SUF2_FAMILY_ID` | `0xe48bff56` / `0xe48bff59` | UF2 family ID the loader accepts |
| `SUF2_MAX_IMAGE_SIZE` | `0x100000` | largest image; sizes the RAM tables (capped to the slot) |
| `SUF2_SIGNING_KEY` | unset | private key used to pack the example app at build time |
| `SUF2_PRODUCTION` | `OFF` | refuse test keys and the default product name |
| `SUF2_LOADER_SIZE` | `0x10000` | flash reserved for the loader |
| `SUF2_FLASH_SIZE` | 2 MB / 4 MB | flash size of your board |
| `SUF2_USB_VID`, `SUF2_USB_PID` | `0x1209`, `0x0001` | the pid.codes test IDs; use your own for products |

With `SUF2_PRODUCTION=ON` the build stops if a key comes from `secret`, `tools/keys` or legacy `host/shared`,
if a certificate says "TEST ONLY", if the product name is the default, or if
`SUF2_SIGNING_KEY` is set. Sign releases offline with the host tools.

CMake invokes the internal helpers in [boards/cmake/](boards/cmake/):
`suf2_keys_header.py` turns public keys into the loader's C table, and
`suf2_master_keys_header.py` builds a separate owner-only master-key header.
Signing private keys are never compiled into the loader. The RP2 loader reserves
4 KiB of stack for the verification/decryption paths and retains its 64 KiB flash region.
RP2 rejects multi-key configurations during configure. Example app packaging
uses the configured signing-key ID, not a separate hardcoded selection.

For example, select decryption keys with:

```sh
tools/firmware/build.sh rp2040 -- -DSUF2_DECRYPTION_KEYS=1:/protected/device-master-key.pem
tools/firmware/build.sh esp32s3 -- -DSUF2_DECRYPTION_KEYS=1:/protected/device-master-key.pem
```

Use the Python or .NET CLI's [keygen command](../host/command-line-guide.md#generate-local-test-keys)
to generate local test keys. Its master bundles are marked test-only. Production defaults
never pick up test AES keys. Generated headers and loader/recovery binaries with
AES keys contain secrets: do not commit or publish them. CI published artifacts
explicitly use `-DSUF2_DECRYPTION_KEYS=`. Embedded AES keys require platform readout
and debug protection; this demo does not provision those protections.

### Flash layout

| Region | RP2040 (2 MB) | RP2350 (4 MB) |
| --- | --- | --- |
| Loader | `0x000000`, 64 KB | `0x000000`, 64 KB |
| META (journal and commit) | `0x010000`, 4 KB | `0x010000`, 4 KB |
| Application slot | `0x011000`, to the end of flash | `0x011000`, to the end of flash |

The application is linked to run at `0x10011000` (XIP address), and packages
must use that load address. There is no staging area: blocks are programmed into
the slot as they arrive. The first image write invalidates the previous
application's boot eligibility, so a failed or interrupted copy after that
point leaves the loader in update mode. Manifest fragments alone do not modify
application flash; rejection before the first image write leaves the old
application and metadata intact.

### What the loader does

At reset:

1. If an app asked for update mode (a one-shot flag in watchdog scratch
   registers), go to update mode.
2. If META holds a journal but no commit, the copy finished but the commit
   record was not written. Verify the application again and commit.
3. If META holds a committed install, authenticate the retained manifest and
   hash the installed application before jumping to it.
4. Otherwise go to update mode.

In update mode it is a USB drive. Each written sector goes to the SUF2
block-processing API. An image block is decrypted if needed and programmed into
the application slot immediately. The first image write invalidates META;
sector updates preserve bytes outside the supplied range. When the last block
arrives the loader:

1. verifies the manifest signature, exact block coverage and every region digest against flash;
2. hashes the installed regions again using the authenticated manifest views,
   then writes its manifest journal;
3. writes the commit record and reboots.

A power cut during reception leaves a partial application and no commit, so
the loader stays in update mode and you copy the file again. A cut after the
journal is finished on the next boot. The loader itself is never written.

The RP2 [flash store](boards/rp2/suf2-boot/src/storage/flash_store.c) owns hardware
writes, the retained-manifest journal and commit flow. It has one streaming
destination and no generic storage callbacks or alternative copy-install path.
[msc.c](boards/rp2/suf2-boot/src/usb/msc.c) supplies TinyUSB callbacks and
forwards writes to [suf2_disk_port.c](boards/rp2/suf2-boot/src/usb/suf2_disk_port.c),
which assembles partial writes and routes complete sectors to the demo receiver.
The ESP32-S3 recovery application has its own
[write port](boards/esp32s3/suf2-boot/src/usb/suf2_disk_port.c).
[suf2_disk.c](suf2/src/suf2_disk.c) only renders the volume.
Board-specific USB descriptors,
boot-vector checks, update-request handling and the main loop stay in RP2.

Validate these adapters and the private receiver/store manually on the board,
including interrupted writes and recovery; see
[manual bootloader validation](#manual-bootloader-validation).

### Writing your own application

In your CMake project, after `suf2_rp2.cmake` is included:

```cmake
add_executable(my_app main.c)
target_link_libraries(my_app PRIVATE pico_stdlib)
suf2_rp2_add_app(my_app)
```

`suf2_rp2_add_app` links the app to the application slot and makes the generated
`suf2_board_config.h` available. Its shared layout and update-request definitions
come from the board-level
[configuration template](boards/rp2/suf2_board_config.h.in).
Reboot-to-update behavior is application-specific: the
[blink example](boards/rp2/blink/blink.c) writes the one-shot watchdog request
and reboots directly when the user types `u`. No application helper code is
injected by the build function.
`suf2_rp2_add_app` also packs the app at build time when `SUF2_SIGNING_KEY` is set,
writing `<target>.suf2` at the build root. Both board integrations use the
[Python host packer](../host/python/README.md) directly from the source tree;
no separate packer installation is needed. Signing keys must be unencrypted
PKCS#8 P-256 PEM files, as required by that CLI.
To pack by hand, use the same product name, family ID and signing-key ID with the
dashboard or the Python CLI:

```sh
tools/host/run_python.sh pack --input my_app.bin --base 0x10011000 \
    --output my_app.suf2 --key release-private.pem --key-id 1 \
    --product SUF2RP2040 --family 0xe48bff56 --creator suf2-firmware
```

On RP2040 the slot starts with the app's 256-byte boot2 copy, and the
vector table is at `0x10011100`. On RP2350 the vector table is at the start
of the slot.

## The ESP32-S3 integration

See the [ESP32-S3 board guide](boards/esp32s3/README.md) for SDK setup, partition
layout, native USB wiring, keys, signing and recovery:

```sh
cmake -DSUF2_FETCH=esp-idf -P firmware/boards/cmake/suf2_dependencies.cmake
firmware/lib/esp-idf/install.sh esp32s3
tools/firmware/build.sh esp32s3
tools/firmware/flash.sh esp32s3 --port /dev/ttyUSB0 --blink --dry-run
```

It has separate `suf2-boot/` and `blink/` ESP-IDF projects. The custom second-stage
bootloader verifies committed SUF2 metadata and the installed image on every
boot, then exposes only one authorized partition to IDF's fallback search.
The two deployable files are `build/esp32s3/esp32s3.bin` for initial serial
provisioning at `0x0`, and `build/esp32s3/blink.suf2` for SUF2BOOT.
The merged loader combines only the custom second stage, partition table and
recovery app; its padding resets intervening gaps such as NVS/PHY data but stops
before META and the installed application.
The recovery application owns its receiver and flash store, uses the portable
block/manifest APIs and disk reader, and reuses the RP2 Mbed TLS backend source.
The bootloader shares this demo's private image checks and read-only flash
access, using ROM SHA and micro-ecc. There is no generic storage callback layer
or unused streaming install path in this buffered demo.

This is an experimental native-container profile: sign the complete ESP-IDF
application BIN with execution-window base `0x42000000`, not a physical partition
offset or flat ELF/HEX conversion. It is not a flat-image conformance claim.
Never use the blink project's default flash command to replace the loader.

## Security limits

Read these before relying on the loader.

- **RP2040 has no secure boot.** Anyone with BOOTSEL, SWD or the flash chip
  can replace the loader and its keys. The loader gives authenticated updates
  and tamper detection, not protection against physical access.
- **RP2350 secure boot is not configured.** The loader runs in Arm secure
  mode, but nothing makes the ROM check the loader, and BOOTSEL stays open.
  Locking a device needs OTP programming, which is irreversible; it is your
  decision and is not automated here. See
  [platform integration](../docs/implementers/platform-integration.md).
- **Authentication is mandatory.** Transit decryption is optional and requires
  provisioned master keys. Installed firmware remains plaintext; the demos
  do not configure encryption at rest or claim encrypted conformance.
- **ESP32-S3 hardware security is not configured.** No eFuses are burned. ROM
  download, debug and flash access can replace the bootstrap chain and keys;
  the build rejects automatic provisioning and validation-bypass configurations.
- **No anti-rollback.** An older, correctly signed package installs.
- **Test USB IDs.** The default VID/PID are for testing only.

## License

BSD-3-Clause. pico-sdk and TinyUSB are BSD/MIT licensed; Mbed TLS is
Apache-2.0 or GPL-2.0-or-later. ESP-IDF is Apache-2.0 and includes components
with their own licenses, including BSD-2-Clause micro-ecc.

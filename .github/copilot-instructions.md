# Working on SUF2

SUF2 is an authenticated UF2 profile with a stable format and prototype host
packers and firmware. Do not describe it as production-ready, security-reviewed, or
hardware-validated without evidence.

## Start with the relevant design

- [Specification](../docs/spec/suf2-specification.md): wire format,
  cryptographic construction, and receiver requirements.
- [Conformance catalogue](../docs/spec/conformance.md): intended test cases;
  it is not proof of implemented conformance.
- [Security design](../docs/security/security-design.md): SUF2-specific
  protections, limits, and platform responsibilities.
- [Design guidelines](../docs/implementers/design-guidelines.md) and
  [platform integration](../docs/implementers/platform-integration.md):
  receiver and board integration requirements.
Keep reusable material in `docs/reference/` platform- and format-independent.
Put SUF2-specific requirements in `docs/spec/` or `docs/security/`, integration
guidance in `docs/implementers/`, and release instructions in `docs/deployment/`.
Write clear, direct prose; distinguish requirements, design intent, and verified
behavior. Update a related document only when the behavior or guidance it owns
changes, not just because a linked wire-format detail changed.

## Documentation ownership

Follow the [documentation index](../docs/README.md) for reading paths and
document ownership.
Do not duplicate wire-format details in other documents.

Keep test plans in `docs/tests/` and dated execution records in
`docs/tests/records/`. Name records `YYYY-MM-DD-<purpose>[-<note>].md`, where
the optional note is descriptive context needed in the filename, not a literal
`-notes` suffix. Omit the note and its hyphen when no extra context is needed.

Keep READMEs, rationale and integration guides free of copied wire tables,
numeric format summaries and exhaustive lists of fields not yet
implemented. Link to the owning section instead. These documents may explain
security meaning, trade-offs and actual tool/board behavior; clearly label
implementation-specific or historical values.

For a format-only change, normally update the specification and affected
conformance cases. Change other documents only if their own meaning, usage,
implementation status or integration guidance changes. Do not add generated
copies or another format-summary file.

## Repository layout

- `host/python/`: Python CLI.
- `host/dotnet/`: `src/Suf2.Core/` is the dependency-light reusable .NET library; `src/Suf2.App/` is one native
  Avalonia desktop/CLI executable named `suf2`, independent of the Direct Dashboard. No arguments open the desktop
  builder; CLI arguments run the packer. Matching projects under `tests/` cover core internals, app behavior and the
  public API; `Suf2.Api.Tests` has a Core-only reference. Shared compiler settings and package versions live in the
  root props files. `Suf2.Core` is published to NuGet by `publish-nuget.yml` after a final-tag release.
- `host/direct/`: static browser dashboard; browser UI in `web/ui/`, UI-free library in
  `web/core/{input,keys,output}/`, Node tests in `test/`.
  `dashboard_site.py` is a local-serving/release-staging convenience tool;
  do not add a separate test suite or CI test-site build for it.
- `secret/`: intentionally published signing and AES test keys used by default
  development firmware builds; never use them for products.
- `tools/keys/`: optional local test-key generator and ignored generated keys in
  `local/`.
- `firmware/suf2/`: portable C verifier, staged installer/journal, virtual FAT16
  drive, and tests. `include/suf2/` defines their APIs, storage callbacks, and
  crypto-port contract. Keep the
  core heap-free and independent of board/platform code and crypto libraries.
- `firmware-rs/`: Rust firmware authentication library. `suf2/` (`suf2`) mirrors
  `firmware/suf2/` API, limits and result codes; it is `no_std`, heap-free and
  dependency-free. Crypto ports live per board (`src/port.rs`), like the C boards; none is shared. Keep
  the core free of crypto and board code; keep C and Rust behavior aligned and
  document deliberate deviations in its README. Build outputs go to
  `build/rust`. `firmware-rs/boards/` is a separate workspace of Rust board
  demos (`rp2/`, `stm32h7/`, `blackpill/`, each with its own `src/update/` and `src/port.rs`; `esp32s3/` is a separate
  `esp`-toolchain workspace with a blink app and `boot/`, a staticlib linked into the Rust-only IDF project
  `esp32s3/idf/`, built by `tools/firmware/rust-build.sh esp32s3`); build outputs go to
  `build/rust-boards`; `tools/firmware/rust-build.sh` and `rust-flash.sh` build and flash per-board results in
  `build/rust-<board>/`; keep the Rust and C builds independent. Like the C demos they get builds only, no unit tests.
- `firmware/boards/rp2/`: one CMake project for both chips, with two application
  folders: `suf2-boot/` (boot flow, hardware adapters, app helper and ports)
  and `blink/` (example app). Keep reusable logic in
  `firmware/suf2/`. Select `SUF2_BOARD=rp2040`
  or `rp2350`; keep separate `build/rp2040` and `build/rp2350` caches.
- `firmware/boards/rp2/suf2-boot/src/port/`: example Mbed TLS backend, configuration, and
  build wiring. Implementations belong to board integrations, not the public
  headers or portable core. Native tests explicitly reuse this example port.
- `firmware/boards/stm32h7/`: register-level STM32H753 (NUCLEO-H753ZI) CMake
  project with `common/` board helpers, `suf2-boot/` and `blink/`. It reuses
  the RP2 receiver, MSC glue and ports from source; keep STM32-only code here
  and use CMSIS headers, not HAL. Build into `build/stm32h753`; program the
  loader over ST-LINK and never touch option bytes or RDP.
- `firmware/boards/esp32s3/`: two ESP-IDF projects, `suf2-boot/` (custom
  second-stage boot selection plus USB recovery app and ports) and `blink/`.
  Keep separate `build/esp32s3/{suf2-boot,blink}/` caches. The recovery app reuses
  the RP2 Mbed TLS source; the bootloader uses IDF ROM SHA/micro-ecc.
- The demo bootloaders keep implementation files, private headers, app helpers
  and ports under `suf2-boot/src/`; project CMake entry points and guides remain
  at the top level. Bootloader runtime validation is manual on real hardware;
  do not add host bootloader simulations or demo unit tests.
- `firmware/lib/`: Git-ignored third-party sources pinned and
  downloaded on demand by `firmware/boards/cmake/suf2_dependencies.cmake`. Do not edit vendored
  sources or change their revisions as a side effect of another task.
- `tools/host/`: `run_python.sh`, `run_dotnet.sh`, and `run_dashboard.sh`.
- `firmware/boards/cmake/`: shared board CMake support and internal key-header generators.
- `tools/firmware/`: build/flash scripts; sourced ESP-IDF setup lives under `lib/`.
- `tools/release/`: release version resolution, artifact packaging, notice generation and publication gates.
- `tests/firmware/rust/`: standalone crate that runs the shared vectors through
  the Rust authentication library with its own test-only RustCrypto port; library evidence only.
- `tests/`: Bash entry points under `runner/`, release artifact checks under `release/`
  and firmware system checks under `firmware/`. Firmware
  resource probes, reports and reporter tests belong in `tests/firmware/resources/`.

Keep operational shell scripts under `tools/`, not directly in `host/` or
`firmware/`; Bash test runners belong under `tests/runner/`.
Preserve executable permissions. Resolve repository paths relative
to the script location so scripts work from any working directory. Build
outputs belong in ignored `build/`.

## Security and compatibility

- Authentication is mandatory: do not introduce unsigned packaging, install,
  or boot bypasses. Use established cryptographic libraries, not custom crypto.
- Use the [specification's cryptographic construction](../docs/spec/suf2-specification.md#7-cryptographic-construction)
  and [support and validation](../docs/project/support-and-validation.md)
  rather than copying an algorithm or capability summary here.
  Do not claim encrypted conformance without evidence. For the older direct-key,
  random-nonce prototype, a per-process/local counter does not replace its
  required shared AES-key lifetime invocation budget.
- Preserve low-S signatures, signed-manifest retention, and verification
  before install, after install, and on every boot.
- The three packers must agree on image conversion and signed fields.
  Randomized signatures mean packages need not be byte-identical.
- Preserve the explicit address/range/fill contract. Reject overlaps and
  invalid input; never silently rebase, fill gaps, or discard loaded bytes.
  HEX/ELF retain physical addresses; ELF BSS is not image data.
- The ESP32-S3 demo is an experimental native-container profile: sign the
  complete ESP-IDF application BIN with execution-window base `0x42000000`,
  not a physical partition offset, ELF conversion or merged flash image.
  Do not claim flat-image conformance. Retain its signed-length native-image
  check and single-authorized-partition IDF fallback list.
- Keep firmware and private-key processing local in the dashboard. Do not add
  remote scripts, analytics, key persistence, or server uploads.
- The committed keys in `secret/` are intentionally public test fixtures only.
  Never commit user or production signing/AES keys or generated secret headers,
  or ship test-key-trusting loaders. Do not publish binaries containing AES
  secrets; CI artifact builds explicitly disable `SUF2_DECRYPTION_KEYS`.
  Certificates are example containers, not an implemented CA authorization
  mechanism.
- Platform enforcement is separate from package authentication. RP2040 lacks
  hardware secure boot. Do not automate irreversible RP2350 OTP/security
  provisioning, ESP32-S3 eFuse/flash-encryption provisioning, or flash attached
  hardware without explicit user authorization. Never flash the ESP32-S3 blink
  project's generated bootloader; install its signed package through SUF2BOOT.
- Anti-rollback and encryption at rest are outside the v0.1 design scope.

## Implementing and checking changes

Follow nearby code patterns. Make focused changes, keep dependent call sites
consistent, and surface errors rather than returning success-shaped fallbacks.
Add focused regression tests for changed behavior, not tests that merely
repeat constants or implementation details.

Run the smallest relevant checks first. Commands below assume the repository
root:

```sh
# Python packer
PYTHONPATH=host/python/src python3 -m unittest discover -s host/python/tests -v

# .NET app, tests and independent CLI checks
dotnet test host/dotnet/suf2.slnx -c Release
python3 tests/host/check_cli_interop.py

# Dashboard
npm --prefix host/direct run checks
npm --prefix host/direct test

# Full host checks (inspect output: missing dotnet/npm may be skipped)
tests/runner/run_host_tests.sh

# Rust authentication library unit tests and shared vectors (needs cargo)
tests/runner/run_rust_tests.sh

# Ceedling unit tests (gem install ceedling --no-document first)
tests/runner/run_unit_tests.sh

# Ceedling and native portable-library checks
tools/firmware/build.sh --test-only

# Board builds, without flashing
tools/firmware/build.sh all
# ESP32-S3 requires firmware/lib/esp-idf/install.sh esp32s3 first
tools/firmware/build.sh esp32s3

# Shell syntax and ShellCheck when available
tests/runner/syntax-check-shell.sh
```

Use `tools/firmware/flash.sh --dry-run` for command verification unless a real
flash was requested. Do not present simulation or dry-run results as hardware
validation. Documentation-only changes need no build unless they change a
testable contract.

Portable unit tests live directly in `firmware/suf2/tests/`, with one
`test_<source-name>.c` per portable C implementation, and use Ceedling,
Unity and CMock. Use the latest Ceedling release without Gemfile/Bundler or a
version pin; CI installs it on each run. Mock the crypto contract for isolated tests; retain native
tests with real crypto for library integration evidence.
Keep generated mocks and reports in ignored `build/ceedling-suf2/`.
Keep `firmware/suf2/tests/` limited to Ceedling tests of portable sources.
System-level native, consumer, fuzz, vector and resource checks belong in
`tests/firmware/`. They must not compile demo receiver, storage, USB or boot-flow
sources. Reusing the example crypto provider is allowed.
Keep Bash test entry points in `tests/runner/`; validation helpers and fixture
generators stay with their test sources under `tests/firmware/`. Build, flash,
key-generation and package-production utilities remain under `tools/`.

Do not develop unit tests for code in `firmware/boards/`: it is demo code.
Firmware unit-test development belongs to reusable code in `firmware/suf2/`,
not the board bootloader, adapters, or blink example. Validate demo changes with
builds and static artifact checks; installation, interruption, recovery, USB
behavior and boot enforcement need manual tests on explicitly authorized real
hardware. Do not present library checks as bootloader validation.

## CI and releases

[PR Check](workflows/pr-check.yml) calls reusable host and firmware validation.
Keep workflow commands aligned with the scripts in `tools/`, pin external
actions to commit SHAs, and use least-privilege workflow permissions.

Follow [Releasing SUF2](../docs/deployment/releasing.md) for release gates,
tag-derived package versions, PyPI, and Pages. Release host tools and the
dashboard, not generic loader binaries: each product needs its own trusted
keys and product ID. Do not publish, tag, deploy, or change repository settings
unless requested.

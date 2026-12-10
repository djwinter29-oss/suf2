# SUF2 support and validation

Last checked: 2026-12-04.

This page summarizes supported implementations, available evidence and known
limits. The [specification](../spec/suf2-specification.md) owns the format and
receiver requirements. Implemented features are not proof of conformance,
hardware reliability or product readiness.

## Assurance summary

| Area | Status |
| --- | --- |
| Implementations | Runnable host tools, C and Rust firmware authentication libraries and board-porting demos |
| Full conformance | Not established; existing assertion mappings provide partial coverage |
| Independent security review | Not performed; SUF2 is not an independently reviewed standard |
| Hardware validation | Limited manual runs on one board per demo target; see [hardware evidence](#hardware-evidence) |
| Product readiness | Not a product deliverable: board bootloaders and blink applications are demos |

## Supported implementations

Python, .NET and the browser dashboard target the current SUF2 profile, with
mandatory signing and optional transit encryption. Producers preserve sparse
image regions and support explicit gap filling. Product, provisioned key IDs,
family, image regions and receiver limits must match the receiving integration.
Earlier experimental profiles are incompatible.

| Component | Support and boundary | Usage |
| --- | --- | --- |
| Browser dashboard | Local browser packaging; firmware and selected keys are not uploaded | [Dashboard guide](../../host/direct/README.md) |
| Python CLI and .NET desktop/CLI | Current-profile packaging; .NET opens its desktop builder without arguments, while Python shows help | [CLI guide](../../host/command-line-guide.md), [Python setup](../../host/python/README.md), [.NET guide](../../host/dotnet/README.md) |
| C firmware authentication library | Block processing, manifest authentication, exact-length region hashing and optional FAT16 reads; cryptographic and key providers are required parts of the platform integration | [Library integration](../../firmware/suf2/README.md#apis-and-integration) |
| Rust firmware authentication library and board demos | Second implementation of the authentication library with its own board demos for RP2040, RP2350, STM32H753, Black Pill and ESP32-S3; not independently reviewed | [Rust authentication library guide](../../firmware-rs/README.md), [board demo status](../../firmware-rs/boards/README.md) |
| RP2040/RP2350 demos | Stream candidate bytes into the application slot, then verify before commit; recovery and every boot reverify | [RP2 guide](../../firmware/boards/rp2/README.md) |
| STM32H753 and Black Pill demos | Reuse the RP2 receiver with board-specific flash stores and a shared STM32 boot flow; Black Pill remains experimental | [STM32H7 guide](../../firmware/boards/stm32h7/README.md), [Black Pill guide](../../firmware/boards/blackpill/README.md) |
| ESP32-S3 demo | Verifies a PSRAM-buffered candidate before copying, then verifies installed bytes; experimental native-container profile for a complete ESP-IDF application BIN, not flat-image conformance | [ESP32-S3 guide](../../firmware/boards/esp32s3/README.md) |

Collection, destination authorization, complete coverage, storage access,
installation, journals and boot decisions belong to the integration, not the
portable library. Board guides own provisioning, output paths and recovery
instructions.

## Automated checks

| Evidence | What it covers | Limits and details |
| --- | --- | --- |
| Host functional run | Python, .NET and dashboard suites; conversion, signed metadata, encryption and interoperability checks | [2026-12-02 record](../tests/records/2026-12-02-host-functional-tests.md); local working-tree results, not release qualification or a same-revision CI result |
| Portable unit tests | API contracts, policy rejection, error propagation, output preservation and cleanup with mocked crypto | [Unit-test guide](../../firmware/suf2/README.md#unit-tests-with-ceedling); mocks do not verify cryptographic algorithms |
| Native package and provider checks | Real-crypto package verification, frozen vectors, selected mutations, fragmentation and arrival orders; example Mbed TLS adapter checks | [Native tests](../../firmware/suf2/README.md#native-crypto-tests) and [provider qualification](../../firmware/suf2/README.md#qualifying-a-crypto-provider); no installation, boot or ESP32-S3 ROM-provider validation |
| Consumer, sanitizer, fuzz and resource checks | C/C++ integration, configured layouts, bounded robustness campaigns and partial resource measurements | [Testing](../../firmware/suf2/README.md#testing) and [resource guidance](../../firmware/suf2/README.md#resource-evidence-and-remaining-platform-gates); not exhaustive coverage or MCU RAM budgets |
| Rust authentication library checks | Crate unit tests and the shared vectors run through the Rust library with a test-only RustCrypto port | [Rust authentication library guide](../../firmware-rs/README.md#testing); library evidence only, not hardware or board-port evidence |
| Board builds and artifact checks | Loader/partition bounds, signed-package bytes and ESP32-S3 provisioning-image consistency | [Build guidance](../implementers/building-demos.md); builds do not execute installation or boot |

The host record owns commands, versions, source identities and per-suite
results. It did not exercise real browser/native desktop interaction, the
optional C verifier or hardware. A focused Python API rerun on 2026-12-03 does
not replace that shared run. Consult [workflow runs](https://github.com/djwinter29-oss/suf2/actions)
for CI evidence on a particular revision.

Host CI runs the Avalonia test suite across its three-OS matrix and a native
desktop-window startup check on Windows. The Windows check does not establish
native-window startup on macOS or Linux. Dashboard core tests run under Node;
the browser interaction suite runs in Chromium.

Local fuzz campaigns used UBSan because ASan failed during allocator
initialization on the AArch64 development host. Default CI campaigns retain
ASan+UBSan; local UBSan results are not ASan evidence.

For case-level relationships, use the
[native assertion map](../../tests/firmware/native/report_conformance.py),
[portable unit tests](../../firmware/suf2/tests/) and
[conformance reporting guidance](../spec/conformance.md#reporting-results).
Generated reports mark successful related assertions **Partial**, not a
full-case **Pass**; cases without complete evidence remain **Not run**.
A successful report still sets `full_catalogue_pass` to false.

## Hardware evidence

These are limited manual runs on locally built loaders with published
development keys. Each run covered signed-only and fully encrypted packages:
installation through SUF2BOOT, application start (LED), absence of SUF2BOOT
while the application ran, and button/BOOT recovery to a mountable SUF2BOOT.
All recorded cases passed except one failed first attempt, noted below; the
records describe provenance and capture gaps.

| Board | Record | Limitations or follow-up |
| --- | --- | --- |
| Raspberry Pi Pico (RP2040) and Pico 2 (RP2350) | [2026-12-03](../tests/records/2026-12-03-rp2-update-hardware.md) | Console logs not captured |
| NUCLEO-H753ZI (STM32H753) | [2026-12-02](../tests/records/2026-12-02-stm32-update-hardware.md) | Tester-reported; hashes, versions and USB IDs not recorded |
| WeAct Black Pill V2 (STM32F411CEU6) | [2026-12-03](../tests/records/2026-12-03-stm32-update-hardware.md) | First attempt failed on the application vector table; fixed and retested with SWD observation |
| ESP32-S3 N16R8 | [2026-12-03](../tests/records/2026-12-03-esp32s3-usb-update-hardware.md) | Carrier-board model and UART transcript not captured |
| Rust: Black Pill V2 | [2026-12-05](../tests/records/2026-12-05-stm32-update-hardware-rust-blackpill.md) | Rust loader and blink app; no application-side SWD observation |
| Rust: NUCLEO-H753ZI | [2026-12-09](../tests/records/2026-12-09-stm32-update-hardware-rust-h753.md) | Rust loader and blink app; first attempt failed: USB core reset hung without the FS PHY enabled. Fixed and retested; the fix was not committed at test time |
| Rust: ESP32-S3 | [2026-12-05](../tests/records/2026-12-05-esp32s3-usb-update-hardware-rust-boot.md) | Rust boot decision only; the USB recovery app was the C one |
| Rust: Pico (RP2040) | [2026-12-06](../tests/records/2026-12-06-rp2-update-hardware-rust-rp2040.md) | Rust loader and blink app; no USB-serial or SWD observation |
| Rust: Pico 2 (RP2350) | [2026-12-06](../tests/records/2026-12-06-rp2-update-hardware-rust-rp2350.md) | First attempt failed: the blink app's BOOTSEL read drove flash CS on RP2350. Fixed and retested; the fix was not committed at test time |

The Rust STM32H753 demo has no hardware record yet; it is build-verified only.
These runs are functional checks on one board each, not product validation. They
do not establish power-loss recovery, rejection of invalid packages
on hardware, other board revisions, ESP32-S3 ROM crypto-port qualification or
full conformance. Encrypted runs used local test master keys; release loaders
contain no AES master key. Follow the
[manual validation checklist](../../firmware/README.md#manual-bootloader-validation)
and linked board plans for further execution.

## Remaining validation gaps

- **Conformance and producer qualification:** complete the catalogue cases and
  their required variations. PR7 now has a focused regression for duplicate
  signing/master-key IDs in the board key-header generator; full board-build
  integration evidence is still incomplete. B39-B41 still lack executed
  hardware evidence. The shared producer interoperability run now rebuilds
  encrypted packages and independently checks fresh salts, distinct block
  invocations, decryption and signatures across the participating producers.
  Complete the remaining changed-input/re-chunk rebuild cases and negative
  conformance vectors.
- **Hardware behavior:** exercise invalid-input rejection, excluded-byte and
  short-region preservation, interrupted programming, journal/commit writes,
  recovery and boot enforcement on real boards.
- **Platform integration and resources:** the ESP32-S3 ROM cryptographic path
  belongs to that demo's platform integration; the project has no separate
  crypto-qualification claim. Target stack high-water marks, provider
  allocation peaks and reception limits remain unmeasured.
- **Independent review and release records:** no independent review of the
  format or implementation has been performed. Any future assessment should
  record its scope and findings; keep release claims tied to revision-specific
  evidence under the [release guide](../deployment/releasing.md#cutting-a-release).

Future execution records should identify the tested commit, working-tree
state, commands and relevant tool versions. Keep detailed results in
[dated test records](../tests/records/), not this overview.

## Product integration responsibilities

These are deployment obligations, not missing portable-library features:

- Provision protected product keys, authorized key-ID mappings and local
  product/family/address policy. Published development keys are public
  fixtures: anyone can sign for a loader trusting them, and the public AES
  key provides no confidentiality.
- Adapt storage and recovery to the product layout, validate sparse mappings
  and interruption-safe commit, and authorize special configuration regions
  separately.
- Protect the loader, recovery paths, trust anchors and policy. RP2040 lacks
  hardware secure boot; the other demos do not provision hardware secure boot,
  readout protection or irreversible OTP/eFuse/option-byte settings.
- Assess deployment-specific encryption usage and salt-collision risk.
  Transit decryption is not encryption at rest: installed demo firmware is
  plaintext. Anti-rollback enforcement is outside the v0.1 design scope.

See the [platform integration requirements](../implementers/platform-integration.md)
and [security design](../security/security-design.md). Package authentication
alone does not establish a protected platform trust chain.

## Distribution and automation

Use [GitHub Releases](https://github.com/djwinter29-oss/suf2/releases) for
published host tools, dashboard downloads and board demo assets,
[PyPI](https://pypi.org/project/suf2/) for the Python package,
[crates.io](https://crates.io/crates/suf2) for the Rust `suf2` firmware authentication library, or the
[hosted dashboard](https://djwinter29-oss.github.io/suf2/). Release pages own
current versions and asset availability; this page is not a live release list.

The Rust crate contains the portable authentication library, not board demos or crypto
backends. Its [crate guide](../../firmware-rs/suf2/README.md) describes the
platform ports and integration responsibilities. Automated crate publication
uses the final release tag's version; see
[Rust crate publishing](../deployment/releasing.md#rust-crate-publishing).

Release automation produces signing-only demo archives with matched
provisioning and signed blink images, a public verification key, licenses and
instructions. It uses the protected release signing key and excludes AES
master keys; PR builds use public development fixtures. These are not generic
product bootloaders. See the [release guide](../deployment/releasing.md) for
tagged release steps and the
[signed demo firmware guide](../deployment/signed-demo-firmware.md) for archive
contents and limitations. Product-specific security evidence belongs in the
[platform security considerations](../security/platform-security-considerations.md).

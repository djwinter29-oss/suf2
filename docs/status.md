# SUF2 status

Last checked: 2026-12-01.

This file records implementation compatibility, available evidence and open
work. The [specification](spec/suf2-specification.md) owns the format and
receiver requirements; this page does not redefine them. A feature being
implemented does not establish conformance, hardware behavior or product
readiness.

## Review and assurance

| Area | Current status |
| --- | --- |
| Design documents | Specification, threat model, trust chain and security design are written; SUF2 remains a draft profile, not an independently reviewed standard |
| Implementations | Runnable host prototypes, a portable C library and board-porting demos |
| Full conformance | Not established; the catalogue contains intended cases and explicitly partial assertion mappings |
| Independent security review | Not performed |
| Hardware validation | Not performed for RP2040, RP2350, Black Pill or ESP32-S3; STM32H753 partly exercised on one board: boot verification, pending-commit recovery, application handoff and update request; installation through SUF2BOOT untested |
| Product readiness | Not production-ready; demos are starting points for porting and testing |

Documentation checks, cryptographic models, host tests and cross-builds are
different kinds of evidence. None alone demonstrates a protected platform
trust chain or reliable installation/recovery on a real device.

## Implementation status

**Python, .NET and the dashboard now target the current draft profile.**
Product, provisioned key IDs, family, image regions and receiver limits still
need to match before integrating packaging into a build or CI pipeline.

| Component | What it does today |
| --- | --- |
| [Browser dashboard](../host/direct/README.md) | Produces current-draft packages with mandatory signing and optional transit encryption; firmware and selected keys stay local to the browser |
| [.NET desktop UI](../host/dotnet/README.md) | Embeds the dashboard and uses its package implementation, not the .NET CLI packer |
| [Python CLI](../host/python/README.md) | Produces current-profile packages with sparse regions, provisioned numeric key IDs, signed creation/security metadata and optional transit encryption; also used by firmware builds and native package tests |
| [.NET CLI](../host/dotnet/README.md) | Produces current-profile packages with the Python CLI's options, sparse regions, signed metadata and optional transit encryption; desktop UI remains dashboard-based |
| [Portable C library](../firmware/README.md#the-library) | Processes blocks, authenticates assembled manifests with borrowed views, hashes exact-length plaintext regions and supports per-package decryption through integration-supplied crypto/key ports |
| [Virtual FAT16 drive](../firmware/suf2/include/suf2/suf2_disk.h) | Generates reads for the index, information and status files; `SUF2_DISK_INFO_TEXT` optionally replaces the information callback with compile-time text; host writes remain an integration port |
| [RP2040/RP2350 demo](../firmware/boards/rp2/README.md) | Streams image blocks into one application slot, invalidates old boot eligibility on the first image write, verifies coverage and candidate/installed digests, then journals and commits; pending recovery and every boot authenticate and hash afresh |
| [STM32H753 demo](../firmware/boards/stm32h7/README.md) | Register-level port reusing the RP2 receiver and USB glue; streams through a one-sector RAM cache into a single application slot, verifies, then journals and commits; every boot authenticates and hashes afresh |
| [Black Pill demo](../firmware/boards/blackpill/README.md) | Experimental STM32F411CEU6 port using the shared STM32 boot flow; streams into a single application slot with lazy sector erase and bounded word programming; cross-build and package verification only, no hardware validation |
| [ESP32-S3 demo](../firmware/boards/esp32s3/README.md) | Buffers the plaintext candidate in PSRAM, authenticates and checks it before copying, then verifies installed bytes before journaling and commit; recovery and every boot authenticate afresh; accepts one complete ESP-IDF application BIN under an experimental native-container profile, not flat-image conformance |

All producers preserve sparse address regions and offer explicit gap filling.
Authentication is mandatory. Python output is checked by the portable receiver;
.NET/Python self-checks compare conversion, signed metadata and all supported
encryption modes, with optional native C verification. Wider qualification
and full conformance remain open work.

Python and .NET now share [CLI syntax](cli.md),
including an optional leading `--cli`, matching help, argument diagnostics,
defaults and success summaries. File-format and crypto failure details may
differ between implementations. With no arguments, Python shows help while
.NET opens its dashboard; `--cli` alone shows help in either app.

The portable library does not own collection, destination authorization,
storage reads, complete-image verification, installation, journals or boot
decisions. Those remain integration responsibilities. The RP2 demo uses one
bundled signing public key and at most one master key with direct ID selection;
this is an implementation choice, not a library-wide key-table requirement.

## Demo outputs and porting status

The demos have organized boot, update, storage and USB responsibilities,
with recovery/main orchestration separate from crypto/key adapters. The
[RP2 guide](../firmware/boards/rp2/README.md),
[STM32H7 guide](../firmware/boards/stm32h7/README.md),
[Black Pill guide](../firmware/boards/blackpill/README.md) and
[ESP32-S3 guide](../firmware/boards/esp32s3/README.md) document initial
provisioning, flash segments, signed blink updates and recovery commands.

| Target | Initial provisioning image | Application update |
| --- | --- | --- |
| RP2040 | `build/rp2040/rp2040.uf2` through ROM BOOTSEL | `build/rp2040/blink.suf2` through SUF2BOOT |
| RP2350 | `build/rp2350/rp2350.uf2` through ROM BOOTSEL | `build/rp2350/blink.suf2` through SUF2BOOT |
| STM32H753 | `build/stm32h753/stm32h753.elf` through ST-LINK | `build/stm32h753/blink.suf2` through SUF2BOOT |
| Black Pill (STM32F411CEU6) | `build/blackpill/blackpill.bin` through ST-LINK/SWD | `build/blackpill/blink.suf2` through SUF2BOOT |
| ESP32-S3 | `build/esp32s3/esp32s3.bin`, merging the custom second stage, partition table and recovery app for serial provisioning | `build/esp32s3/blink.suf2` through native USB SUF2BOOT |

Builds and artifact checks cover loader/partition bounds, package authentication
and preservation of the complete blink BIN. ESP32-S3 checks also cover the
merged provisioning image and agreement of generated public-key tables.
These checks do not execute installation or boot on hardware. The Black Pill
cross-build and signed-package checks do not establish its clock, USB, button,
flash-programming or reset behavior on a physical board.

The purpose is quick bring-up and testing of a SUF2-aware bootloader, not a
generic product bootloader release. A familiar UF2-style copy workflow requires
a SUF2-aware receiver; ordinary UF2 loaders do not accept SUF2 packages.

## Validation evidence and limits

Latest local host checks on 2026-11-30:

| Check | Result and scope |
| --- | --- |
| [Python tests](../host/python/tests/) | 22 tests passed, including CLI routing, strict argument validation, image conversion, packaging and cleanup after output failures |
| [.NET tests](../host/dotnet/suf2.Tests/) | 28 tests passed in Release configuration, covering packaging and desktop/CLI launch behavior |
| [Cross-CLI interoperability check](../tests/host/check_cli_interop.py) | Shared argument/help/diagnostic parity checks and 62 package cases passed, including ignored ELF headers, accepted and rejected inputs, encryption and overwrite protection; native C verification was enabled with the enlarged receiver |

These are local working-tree results, not a published release or a claim that
the same revision has passed CI. The self-check compares signed metadata and
image content rather than requiring randomized packages to be byte-identical.

Review follow-up checks also cover non-destructive dashboard staging, rejection
of invalid reference-producer signing IDs, and distribution license texts.
The wheel, staged dashboard and self-contained .NET archive have been checked
locally for their included licenses; .NET notices include its published
dependencies and runtime. These packaging checks do not qualify a receiver.

Ceedling tests cover the portable contracts. Native real-crypto tests reuse the
RP2 Mbed TLS port without running demo receiver, storage, USB or boot-flow code.
The package utility checks block processing, manifest authentication, coverage
and exact region digests; it does not install images or establish boot eligibility.
It also exercises Python CLI packages with sparse regions and optional
encryption, fragmented manifests in enlarged builds, and modified-tag rejection.
The .NET self-check independently decrypts and verifies both CLI outputs with
Python crypto and OpenSSL. Its optional native-verifier run has also checked
both producers, including fragmented manifests, with the enlarged receiver.
This does not add .NET as a dependency of the firmware-native test suite.
Frozen WebCrypto vectors cover signed-only, firmware-only, fully encrypted,
selective and manifest-only transport, sparse regions, full-capacity image
blocks, alternate/maximum key IDs and an enlarged eight-region manifest.
Test-only WebCrypto reblocking of dashboard-signed manifests exercises fragments
through header and region fields without changing the dashboard UI's modes.
Frozen message-hashing signatures are checked by the prehashed provider;
portable mocks also check the exact signature-domain/prefix inputs. Native
provider checks reject malformed/off-curve public points and repeat chunked
GCM with correct/incorrect tags, checking wrapped allocation cleanup where
instrumented. These qualify the example Mbed TLS adapter, not the ESP ROM port.
Seed checks require successful signature verification and GCM authentication,
not just parser reachability. Fuzz assertions also check unchanged failure
outputs, invalid-argument/ignored-input state preservation and failure-latch reset.
Bootloader installation, excluded-sector preservation, interruption, recovery
and boot enforcement require manual checks on real hardware. Former board-demo
simulations and board unit fixtures were removed and are not current coverage.
Library checks do not execute the ESP32-S3 ROM crypto port or establish hardware behavior.

The portable library now exports sanitizer runtime link requirements to
consumers. Independent C/C++ checks cover default, compact and sanitized
configurations, empty/full-cluster disk messages, and reuse of provider
qualification from an independent project. The provider-check helper links
the selected crypto target directly; it does not inherit a second backend
through the core library. Native CI also rejects core-frame or disk-layout
growth beyond its explicit regression ceilings. These are not board RAM
budgets or evidence that another provider has been qualified.
Local fuzz campaigns explicitly select UBSan: both GCC and
Clang ASan runtimes fail during allocator address-space initialization on the
current AArch64 development host. Default CI campaigns retain ASan+UBSan;
their results must be reported separately from local UBSan evidence.
Compiler/object measurements distinguish core storage and partial stack
estimates from provider heap use and actual MCU resource budgets; see the
[firmware resource guidance](../firmware/README.md#resource-evidence-and-remaining-platform-gates).

The [conformance catalogue](spec/conformance.md) maps related assertions to
intended cases. Default and enlarged native builds produce machine-readable
reports: successful related assertions are **Partial**, unexecuted full cases
remain **Not run**, and retired cases are **N/A**. A successful report still
sets `full_catalogue_pass` to false; failed suites exit nonzero and report
failure. This is not a full-case conformance pass.
PR9 and B43-B45 still lack executed integration evidence.

## Security boundaries

- Published development signing and AES keys are public fixtures, not product
  credentials. Default-key demos exercise the update workflow, not secure
  authorization or confidentiality: anyone can sign an update accepted by a
  loader trusting the demo signing key, or decrypt content encrypted with the
  demo master key. Signature and encryption-tag checks still run; their
  success does not establish a trusted publisher when the keys are public.
- RP2040 has no hardware secure boot. The RP2350, STM32H753, Black Pill and ESP32-S3 demos
  do not provision hardware secure boot, readout protection or irreversible
  OTP/eFuse/option-byte settings.
- Protecting the loader, recovery paths, trust anchors and local policy remains
  a platform responsibility; a signed package alone does not establish a
  protected trust chain.
- Optional transit decryption does not provide encryption at rest. Installed
  demo firmware is plaintext, and no anti-rollback enforcement is implemented.

## Distribution and automation

Distribution availability checked on 2026-12-01:

- [GitHub Releases](https://github.com/djwinter29-oss/suf2/releases) contains
  published releases with .NET app/CLI archives, an offline dashboard, Python
  wheels and checksums.
- The [hosted dashboard](https://djwinter29-oss.github.io/suf2/) serves the SUF2
  Package Builder.
- The [`suf2` package](https://pypi.org/project/suf2/) is published on PyPI;
  the latest checked version is 0.0.5.

Use the hosted dashboard or downloaded .NET app/CLI without cloning the
repository. Install the Python package from PyPI, or follow the
[source installation guide](../host/python/README.md) for a checkout.

The release automation builds board-specific signing-only demo
archives using the `firmware-release` environment's protected signing key.
These contain matched loader/provisioning and signed blink images, a public
verification key, licenses and instructions, with separate archive checksums.
AES master keys are excluded. PR builds continue to use public development
fixtures without access to the release secret. The latest published v0.0.6
release includes archives for RP2040, RP2350 and ESP32-S3, but not STM32H753 or
Black Pill. The release workflow packages both STM32 demos for future releases;
a new release must be published before their archives appear. Expand
**Show all assets** on the release page if GitHub initially truncates the asset list.
These are not generic product bootloader binaries. Production
signing/provisioning and release qualification remain separate gates under the
[release guidance](deployment/releasing.md). This page is not a live CI result;
consult the [workflow runs](https://github.com/djwinter29-oss/suf2/actions)
for a particular commit.

## Earlier experiments

Earlier signed-header, direct-key encryption and untyped transport experiments
are not compatible with the current profile. Current Python and .NET CLIs
replace their earlier signed-only profile and do not emit it as a fallback.
Exact acceptance rules belong to the
[specification](spec/suf2-specification.md#11-releases-and-compatibility).

## Open work

| Task | Notes |
| --- | --- |
| Provision product key IDs | Development ID maps exist; define protected production maps for signing and dedicated master keys. Reject zero IDs, unknown IDs and ambiguous mappings |
| Encrypted producer validation | Python, .NET and the dashboard implement encryption. Expand independent coverage of fresh salts, one encryption per block number and changed-run rebuilds; assess salt-collision risk for each deployment |
| Conformance coverage | Implement the catalogue cases and report results for each supported processing strategy |
| Test vectors | Frozen dashboard/WebCrypto vectors include selective encryption, manifest-only encryption, arbitrary field fragmentation and key-ID boundaries. Extend changed-region attacks and additional count/reordering variants; do not infer complete vector coverage |
| Resource measurements | Compiler/layout and sample native-allocation reports exist. Measure task/interrupt high-water marks, provider allocation peaks, reception limits, flash alignment and short-region overhead on real boards |
| Product storage integrations | Adapt the demo storage to product layouts and validate sparse mappings, excluded-byte preservation and interruption-safe commit on hardware. Authorize any special configuration regions separately |
| Independent review | Commission a security review of the format and of the first implementation before making assurance claims |
| First release | Freeze the release contract and matching implementations, record qualification evidence and follow the [release gates](deployment/releasing.md#cutting-a-release) |

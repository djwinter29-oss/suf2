# SUF2 implementation status

Last checked: 2026-12-04.

This file records implementation compatibility, available evidence and open
work. The [specification](../spec/suf2-specification.md) owns the format and
receiver requirements; this page does not redefine them. A feature being
implemented does not establish conformance, hardware behavior or product
readiness.

For a quick overview, start with [Review and assurance](#review-and-assurance)
and [Implementation status](#implementation-status). The validation sections
are detailed maintainer evidence; the [case map](#catalogue-related-existing-coverage)
records partial coverage, not full conformance results.

## Review and assurance

| Area | Current status |
| --- | --- |
| Design documents | Specification, threat model, trust chain and security design are written; SUF2 is not an independently reviewed standard |
| Implementations | Runnable host tools, a portable C library and board-porting demos |
| Full conformance | Not established; the catalogue contains intended cases and explicitly partial assertion mappings |
| Independent security review | Not performed |
| Hardware validation | Limited manual runs on one board per demo target; see [Hardware evidence](#hardware-evidence) |
| Product readiness | Not production-ready; demos are starting points for porting and testing |

Documentation checks, cryptographic models, host tests and cross-builds are
different kinds of evidence. None alone demonstrates a protected platform
trust chain or reliable installation/recovery on a real device.

## Implementation status

**Python, .NET and the dashboard now target the current SUF2 profile.**
Product, provisioned key IDs, family, image regions and receiver limits still
need to match before integrating packaging into a build or CI pipeline.

| Component | What it does today |
| --- | --- |
| [Browser dashboard](../../host/direct/README.md) | Produces packages under the current SUF2 profile with mandatory signing and optional transit encryption; firmware and selected keys stay local to the browser |
| [.NET desktop UI](../../host/dotnet/README.md) | Native Avalonia builder using the same C# packaging workflow and packer as the CLI; independent of the browser dashboard |
| [Python CLI](../../host/python/README.md) | Produces current-profile packages with sparse regions, provisioned numeric key IDs, signed creation/security metadata and optional transit encryption; also used by firmware builds and native package tests |
| [.NET CLI](../../host/dotnet/README.md) | Produces current-profile packages with the Python CLI's options, sparse regions, signed metadata and optional transit encryption |
| [Portable C library](../../firmware/README.md#the-library) | Processes blocks, authenticates assembled manifests with borrowed views, hashes exact-length plaintext regions and supports per-package decryption through integration-supplied crypto/key ports |
| [Virtual FAT16 drive](../../firmware/suf2/include/suf2/suf2_disk.h) | Generates reads for the index, information and status files; `SUF2_DISK_INFO_TEXT` optionally replaces the information callback with compile-time text; host writes remain an integration port |
| [RP2040/RP2350 demo](../../firmware/boards/rp2/README.md) | Streams image blocks into one application slot, invalidates old boot eligibility on the first image write, verifies coverage and candidate/installed digests, then journals and commits; pending recovery and every boot authenticate and hash afresh |
| [STM32H753 demo](../../firmware/boards/stm32h7/README.md) | Register-level port reusing the RP2 receiver and USB glue; streams through a one-sector RAM cache into a single application slot, verifies, then journals and commits; every boot authenticates and hashes afresh |
| [Black Pill demo](../../firmware/boards/blackpill/README.md) | Experimental STM32F411CEU6 port using the shared STM32 boot flow; streams into a single application slot with lazy sector erase and bounded word programming |
| [ESP32-S3 demo](../../firmware/boards/esp32s3/README.md) | Buffers the plaintext candidate in PSRAM, authenticates and checks it before copying, then verifies installed bytes before journaling and commit; recovery and every boot authenticate afresh; accepts one complete ESP-IDF application BIN under an experimental native-container profile, not flat-image conformance |

All producers preserve sparse address regions and offer explicit gap filling.
Authentication is mandatory. Python output is checked by the portable receiver;
.NET/Python self-checks compare conversion, signed metadata and all supported
encryption modes, with optional native C verification. Wider qualification
and full conformance remain open work.

Python and .NET follow the shared [CLI guide](../../host/command-line-guide.md).
Their no-argument behavior differs: Python shows help, while .NET opens its
native desktop builder. File-format and cryptographic error details may also differ.

The portable library does not own collection, destination authorization,
storage reads, complete-image verification, installation, journals or boot
decisions. Those remain integration responsibilities. The RP2 demo uses one
bundled signing public key and at most one master key with direct ID selection;
this is an implementation choice, not a library-wide key-table requirement.

## Demo outputs and porting status

The demos have organized boot, update, storage and USB responsibilities,
with recovery/main orchestration separate from crypto/key adapters. The
[RP2 guide](../../firmware/boards/rp2/README.md),
[STM32H7 guide](../../firmware/boards/stm32h7/README.md),
[Black Pill guide](../../firmware/boards/blackpill/README.md) and
[ESP32-S3 guide](../../firmware/boards/esp32s3/README.md) document initial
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
These checks do not execute installation or boot on hardware; the manual
runs summarized under [Hardware evidence](#hardware-evidence) do.

The purpose is quick bring-up and testing of a SUF2-aware bootloader, not a
generic product bootloader release. A familiar UF2-style copy workflow requires
a SUF2-aware receiver; ordinary UF2 loaders do not accept SUF2 packages.

## Validation evidence and limits

Recorded local host checks were refreshed on 2026-12-02. See the
[dated host test record](../tests/records/2026-12-02-host-functional-tests.md)
for commands, runtime versions, source identities and per-producer results.
The Python suite was rerun on 2026-12-03 for a focused API validation
follow-up; this does not replace the shared host-functional run.

The record owns the test counts and per-suite results: dashboard checks, .NET
core/app/public-API tests, and the shared Python/.NET/dashboard interoperability
check (package cases, independent fields, decryption, OpenSSL signatures,
overwrite protection, CLI syntax comparisons and key generation).

These are local working-tree results, not a published release or a claim that
CI passed on the same revision. The record identifies the base commit and
modified working-tree state, with hashes of the shared runner and adapter.
The checks compare signed metadata and image content rather than requiring
randomized packages to be byte-identical. Real browser and native desktop
interaction, the optional C verifier and hardware checks were not run as part
of this host record.

### Hardware evidence

Each row is one limited manual run on one board, using a locally built loader
and the published development keys. Each run covered a signed-only and a fully
encrypted (`--encrypt all`) package: install through SUF2BOOT, application
start (LED), SUF2BOOT absent while the application runs, and button/BOOT
recovery to a mountable SUF2BOOT. All recorded cases passed. The procedures
are in the board test plans; the records note what each run did not capture.

| Board | Record | Notes |
| --- | --- | --- |
| Raspberry Pi Pico (RP2040) and Pico 2 (RP2350) | [2026-12-03](../tests/records/2026-12-03-rp2-update-hardware.md) | BOOTSEL recovery; console logs not captured |
| NUCLEO-H753ZI (STM32H753) | [2026-12-02](../tests/records/2026-12-02-stm32-update-hardware.md) | Tester-reported; hashes, versions and USB IDs not recorded |
| WeAct Black Pill V2 (STM32F411CEU6) | [2026-12-03](../tests/records/2026-12-03-stm32-update-hardware.md) | KEY recovery with SWD observation; the first attempt failed on the application vector table, was fixed and retested |
| ESP32-S3 N16R8 | [2026-12-03](../tests/records/2026-12-03-esp32s3-usb-update-hardware.md) | BOOT recovery; carrier-board model and UART transcript not captured |

Encrypted cases apply only to local development loaders with a test master
key; released loaders contain no AES master key. These runs do not establish
interrupted-flash or power-loss recovery, rejection of invalid packages on
hardware, other board revisions, ESP32-S3 ROM crypto-port behavior,
conformance, security assurance or product readiness.

### Host and packaging checks

Review follow-up checks also cover non-destructive dashboard staging, rejection
of invalid reference-producer signing IDs, and distribution license texts.
The wheel, staged dashboard and self-contained .NET archive have been checked
locally for their included licenses; .NET notices include its published
dependencies and runtime. These packaging checks do not qualify a receiver.

### Portable and native package checks

- **Portable contracts and package verification.** Ceedling tests cover the
  portable contracts. Native real-crypto tests reuse the RP2 Mbed TLS port
  without compiling demo receiver, storage, USB or boot-flow code. The package
  utility checks block processing, manifest authentication, coverage and exact
  region digests. It does not install images or establish boot eligibility.
- **Producer cross-checks.** The package utility exercises Python CLI packages
  with sparse regions and optional encryption, fragmented manifests in
  enlarged builds, and modified-tag rejection. The .NET self-check independently
  decrypts and verifies both CLI outputs with Python crypto and OpenSSL. Its
  optional native-verifier run checks both producers, including fragmented
  manifests, with the enlarged receiver. This does not add .NET as a dependency
  of the firmware-native test suite.
- **Frozen vectors.** WebCrypto vectors cover signed-only, firmware-only,
  fully encrypted, selective and manifest-only transport; sparse regions;
  full-capacity image blocks; alternate and maximum key IDs; and an enlarged
  eight-region manifest. Test-only WebCrypto reblocking exercises manifest
  fragments through header and region fields without changing dashboard modes.
- **Interleaved fixture.** The image-zero fixture has signed-only and fully
  encrypted forms. The native test checks all 24 arrival orders for each and
  rejects bad-tag, wrong-nonce and earlier-AAD-domain variants.

### Provider, fuzz and hardware limits

- **Crypto providers.** Frozen message-hashing signatures are checked by the
  prehashed provider; portable mocks check exact signature-domain and prefix
  inputs. Native provider checks reject malformed/off-curve public points and
  repeat chunked GCM with correct and incorrect tags. Allocation-instrumented
  builds check cleanup after each operation where instrumented. Seed checks
  require successful signature verification and GCM authentication, not just
  parser reachability. These checks qualify the example Mbed TLS adapter, not
  the ESP ROM port.
- **Fuzzing and hardware.** Fuzz assertions cover raw manifests, block
  sequences, region hashing, unchanged failure outputs, state preservation for
  invalid arguments or ignored input, and failure-latch reset. Bounded campaigns
  are robustness evidence, not conformance passes. Bootloader installation,
  excluded-sector preservation, interruption, recovery and boot enforcement
  require manual checks on real hardware. Former board-demo simulations and
  board unit fixtures were removed; library tests do not establish hardware
  behavior or exercise the ESP32-S3 ROM crypto port.

### Resource and sanitizer checks

- The portable library exports sanitizer runtime link requirements to
  consumers. Independent C/C++ checks cover default, compact and sanitized
  configurations, empty/full-cluster disk messages, and reuse of provider
  qualification from an independent project.
- The provider-check helper links the selected crypto target directly rather
  than inheriting another backend through the core library. Native CI rejects
  core-frame or disk-layout growth beyond explicit regression ceilings. These
  ceilings are not board RAM budgets or evidence that another provider has
  been qualified.
- Local fuzz campaigns explicitly select UBSan because both GCC and Clang ASan
  runtimes fail during allocator address-space initialization on the current
  AArch64 development host. Default CI campaigns retain ASan+UBSan; report
  their results separately from local UBSan evidence.
- Compiler/object measurements distinguish core storage and partial stack
  estimates from provider heap use and actual MCU resource budgets. See the
  [firmware resource guidance](../../firmware/README.md#resource-evidence-and-remaining-platform-gates).

The [conformance catalogue](../spec/conformance.md) maps related assertions to
intended cases. Default and enlarged native builds produce machine-readable
reports: successful related assertions are **Partial**, while full cases
without complete evidence remain **Not run**. A successful report still sets
`full_catalogue_pass` to false; failed suites exit nonzero and report failure.
This is not a full-case conformance pass.
PR7 and B39-B41 still lack executed integration evidence.

### Catalogue-related existing coverage

The following map identifies existing assertions related to catalogue cases.
It is not a substitute for a per-case result report. The native verifier's
default test policy is product `suf2 test`, target family `0x12345678`,
application base `0x10020000` and a 64 KiB image window; tests may override it.
The frozen fixtures use dashboard/WebCrypto signing, with test-only WebCrypto
transport reblocking for choices the dashboard UI does not offer. They use the
published signing key and public test-only `bytes(range(32))` master.
Per-vector IDs are recorded in the fixture: signing IDs 1, 7 and 0xFFFFFFFF,
and master IDs 1, 13 and 0xFFFFFFFF. These fixture IDs map public material
only; they do not represent production provisioning.

These are current-format host checks of package bytes, not `flash` or `ram`
installation strategies. They do not execute the ESP ROM crypto provider or
establish hardware behavior. Related catalogue cases remain **Not run** against
their full stated fixtures unless separately reported; passing a subset must
not upgrade the whole case to Pass.

| Related IDs | Existing test / fixture | Verified library assertion |
| --- | --- | --- |
| V1, V4, V19, V23, V32 | `test_frozen_packages_verify_every_region_without_boot_or_install_results`; `dashboard.json` | Signed, firmware-encrypted and fully encrypted frozen vectors authenticate and match every region digest when their region count fits the build; above-capacity vectors reject. Other counts and fragmentation boundaries remain separate cases |
| V20-V22, V28, V30 | `test_frozen_packages_verify_every_region_without_boot_or_install_results`; custom WebCrypto vectors | Selective and manifest-only encryption, full-capacity plaintext/encrypted image blocks, alternate/maximum key IDs, and mixed-encryption fragments splitting magic, count and region entries verify all digests. Other interleavings and fragmentation patterns remain separate cases |
| V49 | `test_fragmented_interleaved_vector_uses_global_block_indices`, `test_v49_interleaved_vectors_accept_every_arrival_order`; `dashboard.json` | The 300-byte image / 160-byte manifest fixture verifies in signed-only and fully encrypted modes for all 24 arrival orders under the portable verifier's configured policy; other receiver strategies and hardware behavior are not covered |
| E1, E22, E25 | `test_frozen_packages_verify_every_region_without_boot_or_install_results`; negative `dashboard.json` vectors | A changed tag, nonce index or earlier AAD domain rejects during block authentication; this does not establish exhaustive crypto coverage |
| V30, E1, E2 | `test_alternate_key_ids_require_exact_authorized_mappings`, `test_full_capacity_image_last_byte_is_authenticated_or_hashed` | Unknown signing/master mappings reject even with the correct test key under another ID; changing the last useful byte of a full-capacity image block rejects in plaintext and encrypted transport |
| I1 | `test_python_cli_current_profile_packages_verify_with_portable_library` | Each image block in supported Python-produced one/two/eight-region packages is mutated independently: plaintext in signing-only mode and ciphertext in encrypted modes. Verification rejects each mutation; encrypted-tag changes also reject |
| T50 | `test_requested_product_family_and_image_window_are_enforced` | Product, family and image-window mismatches reject; the image-first ordering and write-safety conditions in the full case remain untested |
| V5 | `test_reverse_arrival_uses_global_indices_not_address_sorting` | Reversed package-block arrival authenticates and verifies coverage/digests; no storage or boot assertions |
| V50 | `test_manifest_hashes_the_domain_and_unsigned_bytes_once_before_verification`; `test_crypto_vectors.py` | Mocked exact domain/unsigned bytes and frozen WebCrypto message-hashing signature checked through the prehashed provider; other signature-construction variants remain separate cases |
| T56 | `test_image_index_order_is_not_repaired_by_sorting_addresses` | Valid signed-only two-chunk package accepts; swapping its image indices rejects canonical coverage |
| T24, T25, T26, T43 | `test_package_block_count_boundaries_and_indices_are_enforced` | A frozen two-block package accepts; zero, one, mismatched and maximum counts or an out-of-range image index reject |
| I8, T54, T58 | `test_fragment_gaps_and_overlaps_reject_selectively_encrypted_packages` | Shortening useful data rejects coverage; moving its address rejects exact coverage; moving it across the next chunk rejects overlap |
| S2-S5, S7 | `test_manifest_signature_scalar_boundaries_reject_before_provider_calls` | Zero r/s, r/s equal to the order, and the smallest high-S reject without provider calls; maximum permitted r/low-S reach authentication; mocked provider |
| S1a, E1, E2 | `test_signature_plaintext_and_encrypted_tag_mutations_are_rejected` | Changed signature, image plaintext, GCM tag and ciphertext cannot produce a successful package verification |
| S33-S35 | `test_manifest_requires_exact_length_and_bounded_regions`, `test_manifest_rejects_adjacent_overlapping_empty_and_wrapping_regions`, `test_manifest_validates_name_encodings` | Exact length, region ordering/bounds and name constraints reject before publishing views; portable API with mocked provider |
| V35, V39a, V39e, V39f | `test_encrypted_contexts_derive_independently_and_bind_zero_salt`, `test_failed_derivation_is_not_retried_until_explicit_reset` | Zero salt is not unset; contexts bind independently; derivation failures latch and are not retried; mocked provider |
| T40 | `test_session_count_and_encrypted_key_id_cannot_change_after_binding` | Changed encrypted key ID or block count rejects association conflict before reuse; mocked provider |
| E5 | `test_session_firmware_required_policy_allows_plaintext_manifest_but_not_image` | Firmware-required policy accepts plaintext manifest but rejects plaintext image; all-block-required policy remains a separate case |
| E17 | `test_encryption_requires_the_selected_master_and_exact_key_file` | Encrypted package rejects when the selected master key is unavailable; no install or candidate-write behavior is tested |

Sources: [portable manifest cases](../../firmware/suf2/tests/test_suf2_manifest.c),
[portable session cases](../../firmware/suf2/tests/test_suf2_session.c),
[native package cases](../../tests/firmware/native/test_package_verification.py),
[prehashed provider checks](../../tests/firmware/native/test_crypto_vectors.py)
and [frozen dashboard vectors](../../tests/firmware/vectors/dashboard.json).
The [fuzz entry](../../tests/firmware/fuzz/fuzz_suf2.c) supplies separate,
bounded robustness evidence; it does not turn related catalogue cases into
conformance passes.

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
[source installation guide](../../host/python/README.md) for a checkout.

The release automation builds board-specific signing-only demo
archives using the `firmware-release` environment's protected signing key.
These contain matched loader/provisioning and signed blink images, a public
verification key, licenses and instructions, with separate archive checksums.
AES master keys are excluded. PR builds continue to use public development
fixtures without access to the release secret. The latest published release
includes archives for all five targets: RP2040, RP2350, STM32H753, Black Pill
and ESP32-S3. Expand
**Show all assets** on the release page if GitHub initially truncates the asset list.
These are not generic product bootloader binaries. Production
signing/provisioning and release qualification remain separate gates under the
[release guidance](../deployment/releasing.md). This page is not a live CI result;
consult the [workflow runs](https://github.com/djwinter29-oss/suf2/actions)
for a particular commit.

## Earlier experiments

Earlier signed-header, direct-key encryption and untyped transport experiments
are not compatible with the current profile. Current Python and .NET CLIs
replace their earlier signed-only profile and do not emit it as a fallback.
Exact acceptance rules belong to the
[specification](../spec/suf2-specification.md#11-releases-and-compatibility).

## Open work

| Task | Notes |
| --- | --- |
| Provision product key IDs | Development ID maps exist; define protected production maps for signing and dedicated master keys. Reject zero IDs, unknown IDs and ambiguous mappings |
| Encrypted producer validation | Python, .NET and the dashboard implement encryption. Expand independent coverage of fresh salts, one encryption per block number and changed-run rebuilds; assess salt-collision risk for each deployment |
| Conformance coverage | Implement the catalogue cases and report results for each supported processing strategy |
| Test vectors | Frozen dashboard/WebCrypto vectors now include the interleaved image-zero case in signed-only and fully encrypted modes, all 24 arrival orders, and tag/nonce/AAD negative packages. Extend changed-region attacks and additional count/mode combinations; do not infer complete vector coverage |
| Resource measurements | Compiler/layout and sample native-allocation reports exist. Measure task/interrupt high-water marks, provider allocation peaks, reception limits, flash alignment and short-region overhead on real boards |
| Product storage integrations | Adapt the demo storage to product layouts and validate sparse mappings, excluded-byte preservation and interruption-safe commit on hardware; the demos' interruption and power-loss recovery is not yet hardware-tested. Authorize any special configuration regions separately |
| Independent review | Commission a security review of the format and of the first implementation before making assurance claims |
| Release qualification | Published demo releases exist; this work is to freeze the release contract and matching implementations, record qualification evidence and follow the [release gates](../deployment/releasing.md#cutting-a-release) |
| Evidence provenance | For future local results, record the tested commit, working-tree state, commands and relevant tool versions |

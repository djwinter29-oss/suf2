# SUF2 status

This file records what is and is not done. The [specification](spec/suf2-specification.md) describes the format itself and does not change when the status does. Update this file, not the specification, when implementations, reviews or open work change.

## Review and assurance

- The specification text is treated as final for this version of the format.
- It has not had an independent security review and has not been validated on hardware.
- The [conformance catalogue](spec/conformance.md) maps current portable
  assertions to related intended cases; it does not report complete conformance.
  PR9 and B43-B45 have no current executed integration evidence: their former
  demo fixtures were removed, and bootloader runtime validation is manual on hardware.
- Documentation checks and cryptographic models used while writing the specification are not implementation conformance and are not hardware evidence.
- The catalogue now maps additional implementation assertions to related cases,
  with fixture/strategy differences stated explicitly. This mapping does not
  mark unexecuted full catalogue cases as passed.
- Default and enlarged native builds emit a machine-readable catalogue
  disposition report with executed package-assertion results. Partial evidence
  is distinct from full-case passes; unexecuted cases remain Not run and
  out-of-scope cases are explicitly N/A for this host-only reporting scope.

## Implementation status

The browser dashboard, embedded .NET desktop dashboard, and firmware demos
implement the current draft manifest and transport, including optional
encryption. The dashboard and portable APIs support sparse regions within their
configured limits; the ESP32-S3 demo restricts its native-container profile to
one region. Python and .NET CLI packers still emit earlier, unpublished
experiments and need migrating. None of this is evidence of full conformance or
of hardware behavior.

| Component | What it does today |
| --- | --- |
| Browser dashboard | Emits the current manifest and transport: typed blocks, region table, numeric key IDs, printable product name, signed family and security version, and optional HKDF/AES-GCM encryption with a `SUF2KMR1` K_master bundle. Its tests verify its own output; they are not receiver or hardware evidence. |
| .NET desktop UI | Embeds the dashboard and uses its current-draft packaging and optional encryption. It does not use the .NET CLI packer. |
| Portable C library | Processes individual transport blocks, authenticates assembled manifests with borrowed outputs, hashes exact-length plaintext regions incrementally, and supports per-package decryption through crypto/key ports. The optional FAT16 module generates reads; host writes are an integration port. Collection, storage reads, complete image verification, installation, journals and boot decisions are not library APIs. |
| RP2040/RP2350 loader | Uses one bundled signing public key and at most one master key, with direct ID selection. Stages image blocks directly into flash and retains manifest fragments in receiver memory. The first image write invalidates old boot eligibility. Finalization authenticates the manifest once, checks coverage and staged/installed digests, then journals and commits. Pending recovery and every boot authenticate and hash afresh. Both chips cross-build; runtime validation is manual on real hardware and has not been performed. |
| ESP32-S3 recovery and bootloader | Buffers the plaintext candidate image in PSRAM and retains the assembled manifest. Finalization authenticates and checks the candidate before copying, then hashes installed bytes before journaling and commit. Recovery and every boot authenticate afresh. Accepts one region at `0x42000000` (experimental native-container profile). Cross-builds only; not tried on hardware. |
| `tools/firmware/suf2_region_pack.py` | Reference producer for firmware builds and tests (signing and optional encryption). |
| Python and .NET CLI packers | Still produce contiguous, signed-only packages in the earlier framing; the firmware rejects them. |
| Image conversion | The browser and embedded desktop dashboard preserve sparse addressed regions and allow explicit HEX gap filling. Python and .NET CLI packers still produce contiguous images. |

Ceedling tests cover the portable contracts. Native real-crypto tests reuse the
RP2 Mbed TLS port without running demo receiver, storage, USB or boot-flow code.
The package utility checks block processing, manifest authentication, coverage
and exact region digests; it does not install images or establish boot eligibility.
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
and boot enforcement require manual checks on real hardware. The former demo
simulations and retained Ceedling regressions are removed, not current coverage.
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

## Earlier experiments

These formats were never published, so the current format does not promise compatibility with them. They are listed because deployed prototypes still use them.

- **Direct-key transport.** A 40-byte header, up to 436 content bytes, flags 4/5, transmitted nonces and the AEAD domain `SUF2-REGION-BLOCK-AEAD`.
- **Untyped HKDF transport.** Flags 6/7 with an implicit manifest at block index zero.
- **Earlier signed headers.** 48-byte and 52-byte signed headers. They lack the current `security_version` and signed `familyID`, so adding either field requires new signing.
- **Earlier domains.** `SUF2-CHUNK-AEAD`, `SUF2-BLOCK-AEAD`, `SUF2-MAPPED-BLOCK-AEAD`, `SUF2-REGION-BLOCK-AEAD`, `SUF2-MAPPED-IMAGE`, `SUF2-MANIFEST` and `SUF2-MAPPED-MANIFEST`. None of them is valid in the current format.

The current format rejects the flag values 0 through 7 before any content is processed.

## Open work

| Task | Notes |
| --- | --- |
| Migrate Python and .NET CLI packers | Bring them to the same image conversion and package contract as the dashboard and firmware; the desktop UI already uses the dashboard |
| Provision product key IDs | Development ID maps exist; define protected production maps for signing and dedicated master keys. Reject zero IDs, unknown IDs and ambiguous mappings |
| Encrypted producer validation | The dashboard and reference firmware producer implement package encryption. Expand independent coverage of fresh salts, one encryption per block number and changed-run rebuilds; assess salt-collision risk for each deployment |
| Conformance coverage | Implement the catalogue cases and report results for each supported processing strategy |
| Test vectors | Frozen dashboard/WebCrypto vectors include selective encryption, manifest-only encryption, arbitrary field fragmentation and key-ID boundaries. Extend changed-region attacks and additional count/reordering variants; do not infer complete vector coverage |
| Resource measurements | Compiler/layout and sample native-allocation reports exist. Measure task/interrupt high-water marks, provider allocation peaks, reception limits, flash alignment and short-region overhead on real boards |
| Product storage integrations | Adapt the demo storage to product layouts and validate sparse mappings, excluded-byte preservation and interruption-safe commit on hardware. Authorize any special configuration regions separately |
| Independent review | Commission a security review of the format and of the first implementation before making assurance claims |
| First release | Record the frozen format contract and matching implementations under the [release guidance](deployment/releasing.md#cutting-a-release) |

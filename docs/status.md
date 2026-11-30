# SUF2 status

This file records what is and is not done. The [specification](spec/suf2-specification.md) describes the format itself and does not change when the status does. Update this file, not the specification, when implementations, reviews or open work change.

## Review and assurance

- The specification text is treated as final for this version of the format.
- It has not had an independent security review and has not been validated on hardware.
- The [conformance catalogue](spec/conformance.md) lists intended test cases. Focused portable regression tests execute PR9 and B43-B45; the remaining catalogue cases have not been executed against the current-format implementation.
- Documentation checks and cryptographic models used while writing the specification are not implementation conformance and are not hardware evidence.

## Implementation status

The browser dashboard and the firmware receivers implement the current draft
manifest and transport, including sparse regions and the optional encryption
construction. Python and .NET packers still emit earlier, unpublished
experiments and need migrating. None of this is evidence of full conformance or
of hardware behavior.

| Component | What it does today |
| --- | --- |
| Browser dashboard | Emits the current manifest and transport: typed blocks, region table, numeric key IDs, printable product name, signed family and security version, and optional HKDF/AES-GCM encryption with a `SUF2KMR1` K_master bundle. Its tests verify its own output; they are not receiver or hardware evidence. |
| Portable firmware receiver | Implements the current block format, manifest (up to four regions) and per-package HKDF/AES-GCM decryption behind a staging sink. Verifies the signature and every region digest on receipt, at install and on every boot. Host tests, Ceedling unit tests and a flash simulation (including a power cut at every flash operation) pass, using `tools/firmware/suf2_region_pack.py` and the dashboard format as producers. Store regression tests cover preserving excluded sector bytes and rejecting invalid complete slot mappings before writes. |
| RP2040/RP2350 loader | Programs each block into flash as it arrives, then verifies and commits. The first accepted block invalidates the old application. Builds for RP2040 and passes the simulation; not tried on hardware. |
| ESP32-S3 recovery and bootloader | Caches the whole package in PSRAM, verifies it, then erases and programs flash. Accepts one region at `0x42000000` (experimental native-container profile). Cross-builds only; not tried on hardware. |
| `tools/firmware/suf2_region_pack.py` | Reference producer for firmware builds and tests (signing and optional encryption). |
| Python and .NET packers | Still produce contiguous, signed-only packages in the earlier framing; the firmware rejects them. |
| Image conversion | The dashboard preserves sparse addressed regions and allows explicit HEX gap filling. Python and .NET still produce contiguous images. |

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
| Migrate Python and .NET packers | Bring them to the same image conversion, signed fields, typed blocks and encryption contract as the dashboard and firmware |
| Provision integer key IDs | Define matching producer and device maps for signing keys and for dedicated master keys. Reject zero IDs, unknown IDs and ambiguous mappings |
| Encrypted producers | Implement HKDF, fresh CSPRNG salts, one encryption per block number and the rebuild rules for changed runs. Assess salt-collision risk for the deployment instead of substituting a local counter for the old direct-key ledger |
| Conformance coverage | Implement the catalogue cases and report results for each supported processing strategy |
| Test vectors | The specification includes one informative signed-only byte example. Publish broader vectors covering several region counts and every encryption mode, including fragmented manifests, changed-region attacks and reordered reception |
| Resource measurements | Measure reception limits, manifest retention, duplicate-detection storage, per-region boot hashing, flash alignment and short-region overhead on real boards |
| Storage integrations | Demonstrate sparse candidate mapping, preservation of excluded bytes and interruption-safe commit of map, image and manifest. Authorize any special configuration regions separately |
| Independent review | Commission a security review of the format and of the first implementation before making assurance claims |
| First release | Record the frozen format contract and matching implementations under the [release guidance](deployment/releasing.md#cutting-a-release) |

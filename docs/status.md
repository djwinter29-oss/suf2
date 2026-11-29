# SUF2 status

This file records what is and is not done. The [specification](spec/suf2-specification.md) describes the format itself and does not change when the status does. Update this file, not the specification, when implementations, reviews or open work change.

## Review and assurance

- The specification text is treated as final for this version of the format.
- It has not had an independent security review and has not been validated on hardware.
- The [conformance catalogue](spec/conformance.md) lists intended test cases. None of its cases has been executed against an implementation of the current format.
- Documentation checks and cryptographic models used while writing the specification are not implementation conformance and are not hardware evidence.

## Implementation status

The direct browser dashboard now emits the current draft manifest and transport,
including sparse regions and the specified optional encryption construction.
This producer migration is not evidence of receiver compatibility or format
conformance. Python, .NET and firmware still use earlier, unpublished
experiments. Migrating them requires matching producers and receivers, plus new
signing for the changed manifest.

| Component | What it does today |
| --- | --- |
| Packet framing | Python, .NET and firmware use the earlier framing: standard UF2 first magic `0x0A324655`, fixed family `0x1E0424ED`, package identifier, 68-byte transport header, `payloadSize` 476 and image chunks up to 256 bytes. The browser dashboard now emits the current framing from section 3. |
| IDs and manifest | Python, .NET and firmware use 16-byte signing/AES IDs, opaque 16-byte product IDs and 256-byte manifests. The dashboard now emits numeric key IDs, a printable product name, the region table, signed family and security version. |
| Python and .NET packers | Still produce contiguous, signed-only packages with flags 0. |
| Portable firmware receiver | Still accepts earlier contiguous packages with flags 0 and 1, a plaintext `SUF2MFST` manifest and image-only encryption using `SUF2-CHUNK-AEAD`. It does not implement the current global typed-block sequence, sparse region map, fragmented manifest or current encrypted construction. |
| Browser dashboard | Emits the current manifest and transport. It keeps manifest fragments at the start of the global index sequence, then emits image chunks in address order. Its tests independently verify its own output and decryption model; they are not receiver or hardware evidence. It accepts a dedicated `SUF2KMR1` K_master bundle and a separately entered numeric master-key ID; it rejects the legacy direct-AES bundle. |
| Image conversion | The dashboard preserves sparse addressed regions and allows explicit HEX gap filling. Python and .NET still produce contiguous images. |

No receiver currently implements the dashboard's emitted format. Producer
tests do not establish conformance or interoperability.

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
| Migrate remaining packers and receivers | Bring Python, .NET and firmware to the same image conversion, signed fields, typed blocks and encryption contract as the dashboard; implement fragmented manifests, global type-independent block indices, protected limits, and per-region verification at install and boot |
| Provision integer key IDs | Define matching producer and device maps for signing keys and for dedicated master keys. Reject zero IDs, unknown IDs and ambiguous mappings |
| Encrypted producers | Implement HKDF, fresh CSPRNG salts, one encryption per block number and the rebuild rules for changed runs. Assess salt-collision risk for the deployment instead of substituting a local counter for the old direct-key ledger |
| Conformance coverage | Implement the catalogue cases and report results for each supported processing strategy |
| Test vectors | The specification includes one informative signed-only byte example. Publish broader vectors covering several region counts and every encryption mode, including fragmented manifests, changed-region attacks and reordered reception |
| Resource measurements | Measure reception limits, manifest retention, duplicate-detection storage, per-region boot hashing, flash alignment and short-region overhead on real boards |
| Storage integrations | Demonstrate sparse candidate mapping, preservation of excluded bytes and interruption-safe commit of map, image and manifest. Authorize any special configuration regions separately |
| Independent review | Commission a security review of the format and of the first implementation before making assurance claims |
| First release | Record the frozen format contract and matching implementations under the [release guidance](deployment/releasing.md#cutting-a-release) |

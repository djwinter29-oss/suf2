# SUF2 status

This file records what is and is not done. The [specification](spec/suf2-specification.md) describes the format itself and does not change when the status does. Update this file, not the specification, when implementations, reviews or open work change.

## Review and assurance

- The specification text is treated as final for this version of the format.
- It has not had an independent security review and has not been validated on hardware.
- The [conformance catalogue](spec/conformance.md) lists intended test cases. None of its cases has been executed against an implementation of the current format.
- Documentation checks and cryptographic models used while writing the specification are not implementation conformance and are not hardware evidence.

## Implementation status

No packer, firmware receiver or dashboard implements the current format. All of them still use earlier, unpublished experiments. Migrating them requires matching producers and receivers, plus new signing for the changed manifest.

| Component | What it does today |
| --- | --- |
| Packet framing used by all current tools | Standard UF2 first magic `0x0A324655`, fixed family `0x1E0424ED`, a package identifier, a 68-byte transport header, `payloadSize` 476 and image chunks of at most 256 bytes |
| Signing and encryption IDs | Signing-key IDs are 16-byte public-key hash prefixes. AES-key IDs are opaque 16-byte labels |
| Product IDs and manifests | Opaque 16-byte product IDs, given to the packers as 32 hexadecimal digits. Manifests stay 256 bytes and have no region table, `familyID` or `security_version` |
| Python and .NET packers | Contiguous, signed-only packages with flags 0 |
| Portable firmware receiver | Contiguous packages with flags 0 and 1, one encryption mode for the whole package, a plaintext `SUF2MFST` manifest and image-only encryption using `SUF2-CHUNK-AEAD` with the chunk index as nonce input when keys and a supporting port are provisioned. It rejects later flags 2/3, 4/5, 6/7 and 8/9/10/11 in recognized earlier framing and cannot receive an encrypted manifest |
| Browser dashboard | **None** uses flags 0. **Firmware only** and **All blocks** use flags 2/3, including encrypted manifests, with direct AES keys and random transmitted nonces. It rejects repeated nonces within one package but keeps no shared lifetime accounting. It does not use dedicated master keys, fresh salts, HKDF or implicit nonces. See [dashboard limits](../host/direct/README.md#random-nonce-limitation) |
| Image conversion | Every host tool produces one contiguous image. The dashboard's explicit HEX fill creates included bytes; it is not sparse-region support |

Existing tests cover selected behavior of those earlier experiments. They do not show conformance to the current format.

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
| Migrate packers and receivers | Implement specification sections 3 to 9: fragmented manifests, global type-independent block indices, local limits, and per-region verification at install time and at boot |
| Provision integer key IDs | Define matching producer and device maps for signing keys and for dedicated master keys. Reject zero IDs, unknown IDs and ambiguous mappings |
| Encrypted producers | Implement HKDF, fresh CSPRNG salts, one encryption per block number and the rebuild rules for changed runs. Assess salt-collision risk for the deployment instead of substituting a local counter for the old direct-key ledger |
| Conformance coverage | Implement the catalogue cases and report results for each supported processing strategy |
| Test vectors | The specification includes one informative signed-only byte example. Publish broader vectors covering several region counts and every encryption mode, including fragmented manifests, changed-region attacks and reordered reception |
| Resource measurements | Measure reception limits, manifest retention, duplicate-detection storage, per-region boot hashing, flash alignment and short-region overhead on real boards |
| Storage integrations | Demonstrate sparse candidate mapping, preservation of excluded bytes and interruption-safe commit of map, image and manifest. Authorize any special configuration regions separately |
| Independent review | Commission a security review of the format and of the first implementation before making assurance claims |
| First release | Record the frozen format contract and matching implementations under the [release guidance](deployment/releasing.md#cutting-a-release) |

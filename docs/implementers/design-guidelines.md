# SUF2 secure design guidelines

Use this guide to choose a receiver design for the [SUF2 specification](../spec/suf2-specification.md). SUF2 defines the package and required checks; your bootloader chooses when to process blocks, where to store them and how to recover after failure. Protecting the loader, keys and boot policy is a platform responsibility; see [trust-chain.md](../reference/trust-chain.md).

This guide explains design choices, not another wire-format definition.
Use the specification for exact fields, bounds and algorithms, and
[prototype support](../project/implementation-status.md) for the gap
between the proposed contract and runnable implementations.

## 1. Parsing untrusted input

- Treat every incoming sector as hostile. Classify and validate it under the [transport rules](../spec/suf2-specification.md#3-uf2-derived-transport-profile) before retaining it; recheck buffered input when processing it. Recognition is not authentication.
- Establish protected manifest-byte and fragment/metadata capacities before reception; never let incoming or retained metadata enlarge them. Region-count acceptance, including whether to use an expected count, is local policy under the [manifest definition](../spec/suf2-specification.md#6-manifest). Validate fragment ranges before retention and M/R before table/signature offsets; enforce configured count policy before authorization and at boot.
- Keep early family filtering separate from signed target authorization. Apply the [association rules](../spec/suf2-specification.md#4-package-association) before using collected blocks or a cached key; do not infer selection presence from a salt sentinel or plaintext placeholder.
- Collect one update per session. Different salts detect mixed encrypted runs early, but salt matching is not signing authorization; signed-only packages have no package identifier. Exact coverage and final region digests remain mandatory, and all plaintext writes remain provisional until authorization and durable commit.
- Use checked arithmetic for offsets, lengths, counts and flash alignment. Never allocate from an unchecked count.
- Use bounded caller-owned memory and a completeness bitmap. Choose original-byte comparison, full-block fingerprints or conditional [authenticated readback](../spec/suf2-specification.md#authenticated-readback) under the session rules. Readback trades fingerprint storage for repeated authentication and stable plaintext reads; it needs preserved original descriptors/context and cannot replace evidence for unprocessed blocks. A GCM tag alone is never enough.
- Accept blocks in any order. Choose buffering or early processing; assemble the complete manifest before signature verification. Validate association and exact manifest/image coverage before authorization. Reject conflicting duplicates during collection; ignore closed-state input without authentication or readback.
- Interpret addresses and indices under [package layout](../spec/suf2-specification.md#5-package-layout), not one common address rule for both block types. Check non-overlap, exact coverage, completeness and every region digest before authorization; transport chunking is not signing authorization.
- Local policy may permit direct writes at individually validated addresses or map chunks to candidate slots. Never allocate, erase or fill an address span merely because regions are far apart. Special configuration regions require explicit local authorization and stable readback.
- If the board knows each section's expected start, maximum length or exact size, enforce those constraints as protected local policy with a documented mapping for accepted region counts. Fixed buffer capacity does not excuse range/arithmetic, signature, exact-coverage or content-digest checks.
- Fuzz the receiver and verifier before making assurance claims.

## 2. Receive, verify, then commit

Choose processing time and destination layout separately.

| Processing choice | Useful when | Cost or limitation |
| --- | --- | --- |
| Buffer the complete package, then verify and decrypt | You want to reject an invalid package before touching application flash | Space for the package and a plaintext candidate, or enough staging to verify before copying |
| Stage encrypted blocks, then process them later | External storage is available or reception and installation run at different times | Retain the transport fields needed for later checks; cached input is still untrusted |
| Process chunks as they arrive | You want bounded decryption buffers and no full ciphertext cache | Early writes are provisional; completeness and conflict metadata still consume storage |

Any of these can use plaintext staging, an inactive application slot, or destructive recovery. A valid image can be checked in RAM or staging before application writes, then checked again at its final destination. An inactive slot preserves the old slot; destructive recovery may lose the old image and needs independent trusted recovery.

The shared rules are in [specification sections 8 and 9](../spec/suf2-specification.md#8-receiver-behavior). In practice:

1. Keep receipt, processing and authorization separate. A received encrypted block may still be waiting for decryption.
2. Enforce explicit type, global index, role-specific bounds and encryption policy before using plaintext. Authenticate every encrypted block, including manifest fragments. Type is independent of index; nonce indices are not storage slots or per-type counters.
3. Keep the candidate ineligible while changing it. Assemble exact manifest slices in bounded provisional storage, separate from the installed manifest. Authenticate encrypted slices before use; reject overlaps and out-of-range coverage before signature verification.
4. Before authorization, verify M/R, manifest signature and policy, require signed familyID to match every collected block and the protected target, reconcile exact received region coverage and transport completeness, then hash each region's actual stored plaintext.
5. Verify all final destinations, durably store their exact signed region manifest and destination association, then commit eligibility last.

Use bounded field reads and validate the [manifest encodings](../spec/suf2-specification.md#6-manifest) on reception and boot. Do not assume every fixed-width text field is a null-terminated C string, trim canonical product bytes or promote informational metadata into identity, freshness or authorization.

For a single-fragment manifest and two image chunks, deliver the later image chunk first and the manifest last:

| Event | Buffer-first receiver | Incremental receiver |
| --- | --- | --- |
| Later image chunk arrives | Retain the block | Check it and store its useful plaintext at the validated candidate destination |
| Earlier image chunk arrives | Retain the block; manifest is still missing | Check and store its useful plaintext; no commit |
| Manifest arrives | Close collection and process the manifest and buffered chunks | Authenticate/decrypt and check the bounded manifest; finish all required checks |
| Final checks pass | Verify the stored candidate and final destination, then commit | Verify the stored candidate and final destination, then commit |

Neither receiver may commit before the last row. Document the chosen strategy and what happens if a check or write fails; supporting every strategy is not required.

## 3. Interruption safety

- Before modifying a bootable destination, durably invalidate eligibility or ensure trusted boot verification rejects incomplete states.
- A reset discards reception completeness. A new receiving session needs the manifest and every chunk again; old candidate bytes do not count as received.
- Journals are optional platform mechanisms. Validate every field; neither a journal nor a completeness bitmap authorizes firmware.
- Installation recovery is separate from reception. A complete stored candidate and its manifest may be reused after re-authentication under current policy; partial reception needs a fresh transfer. See [specification section 8.3](../spec/suf2-specification.md#83-storage-and-recovery-choices).
- Make every verified region, exact signed manifest containing its region table and destination association durable before eligibility. Any staging map needed for installation recovery must also be durable and revalidated. The record layout is a platform choice; interrupted commits must preserve this invariant.
- Test interruption before and after destructive writes and commit. Old-image preservation depends on the chosen strategy; independent recovery is required when the old image can be lost.

## 4. Boot verification

- Preserve the exact signed manifest in a recoverable plaintext view, even if transport or physical storage is encrypted. Its signed region table supplies all boot ranges and digests; no separate transport chunk map or splitting rule is required at final addresses. Follow the [platform storage rules](../spec/suf2-specification.md#83-storage-and-recovery-choices) for independently managed at-rest encryption.
- Apply the complete [boot verification sequence](../spec/suf2-specification.md#92-boot-verification), including protected target/range policy and every installed region digest. Do not substitute a contiguous or transport-descriptor hash for the specified region checks.
- When storage is encrypted, read the installed plaintext view used for execution, not raw ciphertext or a pre-storage input buffer. Preserve that verified view through handoff and account for platform decryption-state durability and failures.
- Retain signed security_version. Only after signature verification may a separately specified platform rollback policy use it. Its presence does not supply protected persistent state, counter advancement or interruption-safe install/boot enforcement; those remain out of scope.
- Validate every read range before access. Ensure excluded bytes cannot become unverified executable firmware or boot-critical firmware data without an independently trusted mechanism.
- No SUF2 transit ciphertext, salt, nonce, tag, master key or derived package key is needed for boot checks. Platform-managed at-rest keys or decryption state may still be needed; their mechanisms are outside SUF2.
- On failure, enter trusted recovery; do not run the application.
- Measure boot cost per target. Detection is not protection against rewriting the loader or trust anchor; see [trust-chain.md](../reference/trust-chain.md).

## 5. Update entry

- Avoid timed windows and double-reset gestures as authorization mechanisms.
- Without an eligible, verified image, expose trusted recovery.
- A valid application may request one-shot update mode; that grants no package authorization.
- Report failed transfers. Reset sessions on documented local events, not on package data or filesystem flush.
- Do not let package metadata choose a destructive policy or weaken recovery protections.

## 6. Keys

- Keep signing private keys in a protected host pipeline. Provision public keys and local policy in protected storage.
- Key identifiers select among provisioned keys, never package-carried trust roots.
- Use consistent producer/device assignments and protected ID-to-key mappings in separate signing and encryption namespaces. Follow [identifier rules](../spec/suf2-specification.md#61-identifiers), not truncation of older prototype IDs or a default-key fallback.
- The signing-key identifier belongs to the manifest. Per-block encryption selection and AES-key identifier belong only to transport. A producer can choose none, firmware only, all blocks or a selected mixture. Store receiver acceptance separately in protected policy: optional, firmware-required, all-block-required or plaintext-only; the signature does not enforce it.
- Provision dedicated master keys under the [encryption construction](../spec/suf2-specification.md#72-independent-block-encryption); never reuse them directly as cipher keys or for another protocol.
- Account for the package key and library context as bounded session state, including hardware-backed storage if used. Follow the [key-cache rule](../spec/suf2-specification.md#72-independent-block-encryption): deferred processing may defer derivation, and cleanup waits for collection closure and all retained encrypted processing. Incoming traffic cannot rekey the session.
- The committed keys are deliberately public test fixtures; production configurations must not trust them.
- Key rotation and revocation are not part of this draft.
- Follow the [producer sequence](../spec/suf2-specification.md#73-producer-sequence) for fresh runs, retries and copies; a storage-slot index is not a cryptographic block index.
- Renaming a master-key ID does not make salt reuse safe. Changing content, a signature, encryption coverage, chunking or authenticated headers requires a new salt and re-encryption of all encrypted blocks. No cross-tool block-invocation ledger is required for this derived-key construction; salt-collision risk and per-derived-key GCM limits still apply.
- One extracted shared master key exposes all its derived package keys and permits creation of GCM tags; derivation provides no forward secrecy and must not permit image authorization without a signing key.

## 7. Cryptography

- Use maintained libraries, not custom primitives.
- Check public keys and low-S signatures, and distinguish message versus prehash APIs.
- Build signing input, key derivation, nonces and AAD from the [cryptographic construction](../spec/suf2-specification.md#7-cryptographic-construction), not a copied summary or older prototype domain. Keep cryptographic indices separate from storage mapping. Valid tags alone do not identify one signed manifest.
- Do not expose plaintext or parse a decrypted manifest before tag verification. GCM does not replace the manifest signature or final image digest. Use appropriate constant-time comparisons.
- Never retry failed encrypted verification as signed-only.

## 8. Error handling

- Distinguish malformed input, policy rejection, cryptographic failure and storage failure.
- A callback that did not perform its operation must not report success.
- Do not export keys or provisional plaintext through virtual files or diagnostics.
- Report whether recovery preserves the old application or requires a replacement transfer.

## 9. Resource planning

- Derive board flash maps from actual loader size, erase boundaries and program alignment.
- Choose chunk capacity using the [profile bounds and recommendation](../spec/suf2-specification.md#5-package-layout) and actual flash programming units. Out-of-order writes must preserve already received neighboring chunks; use bounded read-modify-program buffers and erase tracking as the flash requires.
- Size completeness, duplicate tracking and manifest storage independently of image storage. The system's maximum manifest capacity is fixed by protected configuration, not received count. Fragmentation permits bounded per-block decryption buffers without a manifest-sized RAM buffer. Provide capacity for supported roles; incremental processing still needs coverage/conflict metadata.
- Separate staging uses a checked local mapping, not the address span. Choose slot stride to cover local chunk capacity and alignment; follow [storage rules](../spec/suf2-specification.md#83-storage-and-recovery-choices) for indexing and bounds. Destructive recovery avoids separate staging at the cost of old-image preservation.
- Boot at final addresses needs the exact signed manifest, not the reception chunk map. Many short chunks increase reception metadata cost.
- Erase/program units crossing gaps must preserve excluded bytes or be rejected before destructive writes. A signed sparse image does not override loader, key, configuration or recovery policy.
- Report maximum image size, metadata cost and flash endurance limits per integration.
- On RP2040/RP2350, erase/program run from RAM with XIP unavailable; account for interrupts and the second core.

Use these sizing relationships with values from the specification and the
chosen implementation. Count actual image chunks; sparse layouts and short
chunks cannot be sized from included-byte length alone.

| Item | Sizing basis |
| --- | --- |
| Complete package | Physical block size times total block count |
| Compact plaintext candidate | Sum of included region lengths |
| Image fixed slots | Aligned slot stride times image chunk count |
| Reception descriptors | Implementation representation of type, global index, address/offset, length and required storage mapping for both roles |
| Retained manifest | Actual serialized manifest length, plus platform record overhead |
| Working manifest/decryption buffers | Protected manifest and image-chunk capacities, including crypto-port needs |
| Completeness bitmap | One bit per tracked block, rounded up to whole bytes |
| Full-block fingerprints, if used | Fingerprint size times total block count |
| Additional readback duplicate context, if used | Original type/encryption mode not already in descriptors; canonical declaration follows original length; stable plaintext remains necessary |

The specification's [resource estimates](../spec/suf2-specification.md#84-resource-estimates-informative)
contain the wire-derived numerical examples. These are separate costs, not a mandatory RAM allocation. Buffered receivers can compare retained original blocks instead of storing a second fingerprint array. Incremental receivers can keep conflict metadata in suitable storage rather than RAM. Account for separate processing progress if receipt and processing are deferred, and for storage alignment and endurance.

During collection, readback requires the unchanged original plaintext and context. Preserve originals/fingerprints before reusing its storage or changing that view. Closed input is ignored, so duplicate-only evidence may be released then; keep anything still needed for local processing, verification, copying or recovery. Platform-encrypted storage must expose the original plaintext view.

## 10. Reviewer checklist

- Can an unchecked package field select trust roots, write destinations or recovery policy?
- Can a partial, rejected or interrupted image become bootable?
- Can the chosen receiver accept reordered input without being forced to process it immediately?
- Are pre-manifest writes bounded by local policy, and are all counts/lengths reconciled with the manifest before authorization?
- Are block tags checked before encrypted plaintext reaches storage or decrypted manifest bytes reach parsing?
- Does local encryption policy check every relevant block, rather than treating one encrypted block as sufficient?
- Does final verification prove exact received region coverage and hash each signed region's actual plaintext, excluding gaps and padding?
- Do flash alignment and duplicates preserve previously received chunks?
- Is the loss/preservation behavior documented, and is recovery independent when required?
- Is every boot verified, and are keys and policy protected by the platform?
- Does eligibility become durable only after all included regions and the exact signed region manifest are durable and associated with the destination?

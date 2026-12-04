# SUF2 secure design guidelines

Use this guide to choose a receiver design for the [SUF2 specification](../spec/suf2-specification.md). SUF2 defines the package and required checks; your bootloader chooses when to process blocks, where to store them and how to recover after failure. Protecting the loader, keys and boot policy is a platform responsibility; see [trust-chain.md](../reference/trust-chain.md).

This guide explains design choices, not another wire-format definition.
Use the specification for exact fields, bounds and algorithms, and
[prototype support](../project/support-and-validation.md) for the gap
between the proposed contract and runnable implementations.

**Core invariant:** Received data stays provisional. Do not make an image
bootable until the complete signed manifest, local policy, exact image
coverage and digests have been checked, final destinations verified, and the
image, manifest and destination association stored durably. Verify the
installed image again on every boot.

For a quick route, sections 1–3 cover reception and installation, 4–5 cover
boot and update entry, 6–7 cover keys and cryptography, and 8–9 cover errors
and resource planning. Use the checklist in section 10 for review.

## 1. Parsing untrusted input

### Bound and validate input

- Treat every incoming sector as hostile. Classify and validate it under the
  [transport rules](../spec/suf2-specification.md#3-uf2-derived-transport-profile)
  before retaining it. Recheck buffered input when processing it; recognition
  is not authentication.
- Set protected capacities for manifest bytes, fragments and metadata before
  reception. Incoming or retained metadata must never enlarge them.
- Decide locally which region counts to accept, including whether to require
  an expected count, as described in the [manifest definition](../spec/suf2-specification.md#6-manifest).
  Validate fragment ranges before retaining them. Before using table or
  signature offsets, check the manifest length (M) and region count (R);
  enforce the configured count policy before authorization and at boot.
- Use checked arithmetic for offsets, lengths, counts and flash alignment.
  Never allocate from an unchecked count.

### Collect and verify one update

- Keep early family filtering separate from signed target authorization. Apply
  the [association rules](../spec/suf2-specification.md#4-package-association)
  before using collected blocks or a cached key. Do not infer selection
  presence from a salt sentinel or plaintext placeholder.
- Collect one update per session. Different salts can flag mixed encrypted
  runs early, but a matching salt does not authenticate the package. Signed-only
  packages have no package identifier.
- Accept blocks in any order. Choose buffering or early processing, and
  assemble the complete manifest before signature verification. Reject
  conflicting duplicates during collection; ignore closed-state input without
  authentication or readback.
- Keep plaintext writes provisional until authorization and durable commit.
- Track received blocks in bounded caller-owned state; a completeness bitmap
  is one option. For duplicates, compare original bytes, retain full-block
  fingerprints or use conditional
  [authenticated readback](../spec/suf2-specification.md#authenticated-readback).
- Authenticated readback can save fingerprint storage, but it requires
  repeated authentication and an unchanged plaintext view. Keep the original
  descriptors and context too. Readback cannot identify an unprocessed block,
  and a Galois/Counter Mode (GCM) tag alone does not prove that a block is
  identical.

### Authorize destinations

- Interpret addresses and indices under [package layout](../spec/suf2-specification.md#5-package-layout);
  do not apply one address rule to both block types. Reject overlaps and
  invalid ranges; section 2 covers full image coverage and digest checks.
  Transport chunk boundaries do not replace signed region authorization.
- Local policy may permit direct writes to individually validated addresses
  or map chunks to candidate slots. Never allocate, erase or fill the span
  between distant regions. Special configuration regions need explicit local
  authorization and stable readback.
- If the board knows each section's expected start, maximum length or exact
  size, enforce those constraints as protected local policy and document how
  accepted region counts map to them. Fixed buffer capacity does not replace
  range, arithmetic, signature, coverage or content-digest checks.

Fuzz the receiver and verifier before making assurance claims.

## 2. Receive, verify, then commit

Choose processing time and destination layout separately.

| Processing choice | Useful when | Cost or limitation |
| --- | --- | --- |
| Buffer the complete package, then verify and decrypt | You want to reject an invalid package before touching application flash | Space for the package and a plaintext candidate, or enough staging to verify before copying |
| Stage encrypted blocks, then process them later | External storage is available or reception and installation run at different times | Retain the transport fields needed for later checks; cached input is still untrusted |
| Process chunks as they arrive | You want bounded decryption buffers and no full ciphertext cache | Early writes are provisional; completeness and conflict metadata still consume storage |

Each strategy can use plaintext staging, an inactive application slot or
destructive recovery. Verify a candidate in RAM or staging before writing
application flash, then verify it again at its final destination. An inactive
slot preserves the old image. Destructive recovery may lose it and needs
independent trusted recovery.

The shared rules are in [specification sections 8 and 9](../spec/suf2-specification.md#8-receiver-behavior). In practice:

1. Keep receipt, processing and authorization separate. A received encrypted
   block may still be waiting for decryption.
2. Check type, global index, role-specific bounds and encryption policy before
   releasing plaintext. Authenticate every encrypted block, including
   manifest fragments. Type does not determine the index; use the global
   index for nonces, not a storage slot or per-type counter.
3. Keep the candidate ineligible while changing it. Assemble exact manifest
   slices in bounded provisional storage, separate from the installed
   manifest. Authenticate encrypted slices before using them. Reject overlaps
   and out-of-range coverage before signature verification.
4. Check manifest length (M), region count (R), signature and local policy.
   Match the signed familyID to every collected block and the protected
   target. Confirm exact region coverage and complete transport, then hash
   each region from its stored plaintext.
5. Verify every final destination. Durably store the exact signed manifest
   and its association between regions and destinations. Commit eligibility
   only after all image data and records are durable.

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
- Before enabling boot, make every verified region, the exact signed manifest
  and its destination association durable. If installation recovery needs a
  staging map, persist and revalidate it too. The record layout is a platform
  choice; interrupted commits must preserve this invariant.
- Test interruption before and after destructive writes and commit. Old-image preservation depends on the chosen strategy; independent recovery is required when the old image can be lost.

## 4. Boot verification

- Preserve the exact signed manifest in a recoverable plaintext view, even
  when transport or physical storage is encrypted.
- At final addresses, use the signed region table for boot ranges and digests.
  A separate transport chunk map or splitting rule is not needed for these
  checks. For at-rest encryption, follow the
  [platform storage rules](../spec/suf2-specification.md#83-storage-and-recovery-choices).
- Apply the complete
  [boot verification sequence](../spec/suf2-specification.md#92-boot-verification).
  Check protected target/range policy and the digest of every installed
  region. Do not substitute a contiguous or transport-descriptor hash for
  these region checks.
- When storage is encrypted, verify the installed plaintext view used for
  execution, not raw ciphertext or a pre-storage input buffer. Preserve that
  verified view through handoff. Account for the durability of platform
  decryption state and for failures.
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

### Provisioning and policy

- Keep signing private keys in a protected host pipeline. Provision public keys and local policy in protected storage.
- Key identifiers select among provisioned keys, never package-carried trust roots.
- Use consistent producer/device assignments and protected ID-to-key mappings in separate signing and encryption namespaces. Follow [identifier rules](../spec/suf2-specification.md#61-identifiers), not truncation of older prototype IDs or a default-key fallback.
- The signing-key identifier belongs to the manifest. Per-block encryption
  selection and AES-key identifier belong only to transport.
- A producer can choose no encryption, firmware-only encryption, encryption
  for all blocks or a selected mixture. Store receiver acceptance separately
  in protected policy: encryption may be optional, required for firmware
  blocks, required for every block or forbidden. The signature does not
  enforce this policy.

### Package key lifetime

- Provision dedicated master keys under the [encryption construction](../spec/suf2-specification.md#72-independent-block-encryption); never reuse them directly as cipher keys or for another protocol.
- Keep each package key and crypto context within bounded session state. If
  hardware-backed storage is used, include it in the storage plan.
- Follow the [key-cache rule](../spec/suf2-specification.md#72-independent-block-encryption).
  You may defer derivation until encrypted blocks are processed, but do not
  clear the context until collection is closed and all retained encrypted work
  is complete. Incoming traffic must not rekey a session.

### Rotation and operational use

- The keys committed in this repository are public test fixtures. Production
  configurations must not trust them.
- Key rotation and revocation are not part of this profile.
- Follow the [producer sequence](../spec/suf2-specification.md#73-producer-sequence) for fresh runs, retries and copies; a storage-slot index is not a cryptographic block index.
- Renaming a master-key ID does not make salt reuse safe. Changing content, a
  signature, encryption coverage, chunking or authenticated headers requires
  a new salt and re-encryption of all encrypted blocks.
- This derived-key construction does not require a shared cross-tool
  block-invocation ledger. Salt-collision risk and per-derived-key GCM limits
  still apply.
- If a shared master key is extracted, an attacker can derive its package keys
  and create GCM tags. Derivation provides no forward secrecy; a signing key is
  still required to authorize an image.

## 7. Cryptography

- Use maintained libraries, not custom primitives.
- Check public keys and low-S signatures, and distinguish message versus prehash APIs.
- Build signing input, key derivation, nonces and additional authenticated
  data (AAD) from the
  [cryptographic construction](../spec/suf2-specification.md#7-cryptographic-construction),
  not a copied summary or older prototype domain. Keep cryptographic indices
  separate from storage mapping. Valid tags alone do not identify one signed
  manifest.
- Do not expose plaintext or parse a decrypted manifest before tag verification. GCM does not replace the manifest signature or final image digest. Use appropriate constant-time comparisons.
- Never retry failed encrypted verification as signed-only.

## 8. Error handling

- Distinguish malformed input, policy rejection, cryptographic failure and storage failure.
- A callback that did not perform its operation must not report success.
- Do not export keys or provisional plaintext through virtual files or diagnostics.
- Report whether recovery preserves the old application or requires a replacement transfer.

## 9. Resource planning

### Flash layout and writes

- Derive board flash maps from actual loader size, erase boundaries and program alignment.
- Choose chunk capacity using the
  [profile bounds and recommendation](../spec/suf2-specification.md#5-package-layout)
  and the flash programming units.
- Preserve neighboring chunks during out-of-order writes. Use bounded
  read-modify-program buffers and track erases as the flash requires.
- For separate staging, use a checked local mapping rather than the span
  between image addresses. Choose a slot stride that covers local chunk
  capacity and alignment. Follow
  [storage rules](../spec/suf2-specification.md#83-storage-and-recovery-choices)
  for indexing and bounds.
- Destructive recovery avoids separate staging but may lose the old image.
- Erase/program units that cross gaps must preserve excluded bytes or be
  rejected before destructive writes. A signed sparse image does not override
  loader, key, configuration or recovery policy.
- On RP2040/RP2350, erase/program code runs from RAM while execute-in-place
  (XIP) flash is unavailable. Account for interrupts and the second core.

### Memory and metadata

- Track completeness, duplicate state and manifest storage independently
  from image data. Set maximum manifest capacity in protected configuration,
  not from the received count.
- Fragmentation permits bounded per-block decryption buffers instead of a
  manifest-sized RAM buffer. Incremental processing still needs coverage and
  conflict metadata for each supported role.
- Boot verification at final addresses needs the exact signed manifest, not
  the reception chunk map. Many short chunks increase reception metadata
  cost.
- Report maximum image size, metadata cost and flash endurance limits per integration.

### Estimate storage

Use the sizing relationships below with values from the specification and the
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
| Completeness bitmap, if used | One bit per tracked block, rounded up to whole bytes |
| Full-block fingerprints, if used | Fingerprint size times total block count |
| Additional readback duplicate context, if used | Original type/encryption mode not already in descriptors; canonical declaration follows original length; stable plaintext remains necessary |

The specification's
[resource estimates](../spec/suf2-specification.md#84-resource-estimates-informative)
contain wire-derived numerical examples. These are separate costs, not a
mandatory RAM allocation.

- Buffered receivers can compare retained original blocks instead of storing
  a second fingerprint array.
- Incremental receivers can keep conflict metadata in suitable storage rather
  than RAM.
- If receipt and processing are deferred, account for separate processing
  progress. Include storage alignment and endurance in the plan.

For readback during collection:

- Keep the original plaintext and context unchanged.
- Preserve originals or fingerprints before reusing their storage or changing
  the plaintext view.
- After collection closes, duplicate-only evidence may be released because
  new input is ignored.
- Keep evidence still needed for local processing, verification, copying or
  recovery.
- Platform-encrypted storage must expose the original plaintext view.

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

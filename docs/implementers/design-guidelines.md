# SUF2 receiver design guidelines

An updater receives package data, decides whether it is valid, writes an image
and controls whether that image may boot. Keep those decisions separate:
receiving bytes does not authorize them, finishing a write does not commit an
image, and install-time checks do not replace verification at every boot.

**Audience:** Firmware engineers choosing how a SUF2 receiver processes,
stores and commits an update. If you are new to the format, start with the
specification's
[receiver requirements](../spec/suf2-specification.md#8-receiver-behavior).

Use this guide to make receiver design choices. The
[specification](../spec/suf2-specification.md) defines required behavior and
is authoritative; its uppercase MUST/SHOULD statements define profile
requirements. This guide offers ways to meet them, not extra requirements.
Its imperative wording is design guidance; follow the linked specification
MUST/SHOULD statements to determine what the profile requires. Tables and
examples describe implementation choices.

The [platform integration notes](platform-integration.md) describe current
board demos. Product decisions about threats, boot trust, key custody,
provisioning, platform protections, recovery promises, rollback,
confidentiality and qualification evidence belong in the
[platform security considerations](../security/platform-security-considerations.md).
The [support and validation page](../project/support-and-validation.md)
records implementation status and available evidence.

**Core invariant:** Do not let a candidate boot until its signature and
target policy pass, its regions are complete, and their digests match at the
destination the application will use. Save the exact manifest and destination
association before commit. Verify the installed image again before every
application start.

**Start here:** Sections 1–5 cover input, installation, interruption,
verification and update entry. They are grouped by design concern, not runtime
order. Sections 6–7 cover keys and cryptography, sections 8–9 cover errors
and resource planning, and section 10 provides review questions.

## 1. Bound and collect input

### Set limits before reception

- Treat every incoming block as untrusted. Classify it under the
  [transport rules](../spec/suf2-specification.md#3-uf2-derived-transport-profile)
  before storing it, then validate it again when processing it. Recognizing a
  block does not prove that it is authentic.
- Set protected limits for manifest data, fragments and metadata before
  reception. Data in the package must not increase those limits.
- Decide which region counts the receiver supports. Check lengths, counts,
  fragment ranges and arithmetic before using offsets or allocating memory.
  Apply the same region-count policy during authorization and boot; see the
  [manifest requirements](../spec/suf2-specification.md#6-manifest).

### Collect one update

- A family ID can help reject unrelated blocks early, but the signed manifest
  determines whether an image is authorized for this target. Follow the
  [package association rules](../spec/suf2-specification.md#4-package-association)
  before using collected blocks or a cached key. Do not select a key from a
  salt sentinel or placeholder plaintext.
- The [session rules](../spec/suf2-specification.md#82-sessions) start
  collection with the first block that passes transport checks and close it
  on a local reset: disconnect, re-enumeration, reboot, timeout or local
  command. These events group blocks; they do not prove their origin.
  Signed-only blocks have no package identifier, so the receiver cannot
  identify their transfer from a block alone. Accept blocks in any order, then
  authorize the image using its signature, target policy, exact region
  coverage and digest checks.
- Track completeness and conflicts in bounded state. Reject conflicting
  duplicates by comparing retained bytes, storing fingerprints or using
  [authenticated readback](../spec/suf2-specification.md#authenticated-readback)
  (reading stored data and authenticating it again). Readback saves
  fingerprint storage, but requires the original plaintext and context to
  remain unchanged. A Galois/Counter Mode (GCM) tag alone does not prove that
  two blocks are identical; readback also cannot detect a block that was never
  processed.
- Once collection is closed, ignore new input rather than authenticating or
  reading it back. Duplicate tracking used only for collection can then be
  released if no later step needs it.

### Authorize destinations

An address in a block is a request, not permission to write there. Interpret
addresses and indices according to the
[package layout](../spec/suf2-specification.md#5-package-layout), then reject
overlaps and invalid ranges. Local policy can allow writes to validated
destinations or map chunks into candidate storage slots. This is a storage
mapping, not permission to rebase signed regions: preserve their authenticated
addresses in the execution view. See the
[storage and recovery rules](../spec/suf2-specification.md#83-storage-and-recovery-choices).
Do not erase or fill the gaps between distant regions. Give special
configuration regions explicit authorization and verify programmed bytes by
reading them back. If the board has expected region starts or lengths, enforce
them as protected local policy.

## 2. Choose a processing and storage strategy

The manifest may arrive after the image blocks. You can buffer those blocks
until the manifest arrives, or write them as they arrive to a candidate that
cannot boot. Either way, wait for the manifest and all required checks before
commit.

Choose separately when to process the blocks and where to store them:

| Strategy | Useful when | Main cost |
| --- | --- | --- |
| Buffer the complete package | You want to reject invalid input before touching application flash | You need room for the package and a plaintext candidate or verification staging |
| Stage encrypted blocks | Reception and installation happen at different times | Keep the information needed to check the staged data later |
| Process blocks as they arrive | You want to avoid storing a full ciphertext package | Track missing or conflicting blocks and plan for interrupted writes |

Any strategy can use plaintext staging, an inactive slot or destructive
recovery. An inactive slot may preserve the previous image; destructive
recovery may not.

Whichever strategy you choose, follow the checks required by the
[receiver requirements](../spec/suf2-specification.md#8-receiver-behavior)
and [candidate verification and commit rules](../spec/suf2-specification.md#91-candidate-verification-and-commit).
The storage strategy is your choice; the candidate must stay out of boot
selection until its final destination and commit records are ready.

If the receiver supports resuming a copy without a fresh package, durably
retain the recovery information before starting that copy: the exact signed
manifest, its destination association and any staging map needed to find the
source. These records support recovery; they do not make the candidate
bootable.

1. **Check each block.** Before releasing plaintext, check its type, global
   index, bounds and encryption policy. Verify the GCM tag of every encrypted
   block, including manifest fragments. For nonces, use the
   [global block index](../spec/suf2-specification.md#72-independent-block-encryption),
   not a storage slot or per-type counter.
2. **Complete the candidate.** Assemble the complete manifest and verify its
   signature. Check that the signed family matches the collected blocks and
   protected target, then apply local policy. Account for every required block
   and process any buffered image blocks. Confirm exact coverage of each
   declared region. Then stop writes to the candidate and hash each region.
   Block-level checks do not establish complete region coverage or match the
   signed digests.
3. **Verify the destination.** Before copying from staging, verify the staged
   source. Then verify every region at its final destination. A pre-copy check
   cannot verify a later copy.
4. **Commit.** Make sure the exact manifest, destination association and any
   required recovery records are durable. If they were saved before a
   resumable copy, validate them. Make the candidate bootable only after every
   final region and required record is durable.

Read fixed-width fields using their specified lengths. Do not assume they are
null-terminated strings, change canonical bytes, or treat informational
metadata as identity or authorization. See the specification's
[manifest encodings](../spec/suf2-specification.md#6-manifest).

## 3. Interruption safety

Power can fail at any point during an update. The specification's
[storage and recovery rules](../spec/suf2-specification.md#83-storage-and-recovery-choices)
define when installation may resume. The practical rule is:

- If reset occurs before a candidate has passed verification, discard the
  session's completeness state. Leftover bytes do not prove the transfer was
  complete, so require a fresh package.
- **If a copy is interrupted,** resume only when the receiver durably retained
  the recovery information before copying. Verify the retained manifest's
  signature and current target policy, validate the staging-to-destination
  map, and check every staged region against its signed digest. Keep the
  staged source until the final destination passes verification. A journal
  helps locate interrupted work; it does not prove the staged bytes are intact.
- **If the image is already at its final destination and only commit was
  interrupted,** there may be no staging map. Verify the retained manifest's
  signature and current target policy, validate the durable destination
  association, then hash every installed region at its final address against
  the signed digest. Complete commit only if all checks pass.
- If a required check for the applicable recovery path fails, require a fresh
  package.
- Before changing an active destination, durably invalidate its boot
  eligibility or make boot verification reject an incomplete image, as
  required by the
  [storage and recovery rules](../spec/suf2-specification.md#83-storage-and-recovery-choices).
- A journal is optional. Validate its fields and treat it as recovery metadata,
  never as authorization to boot.
- If the strategy can lose the old image, provide an independent trusted
  recovery path.

## 4. Boot verification

Before every application start, make the exact retained manifest available to
the verifier as plaintext; it need not be stored in plaintext. Bound the
manifest read and validate its length before using any fields. Verify the
manifest signature before trusting its target or region claims. Then apply
protected local policy and validate each final address range before reading
image bytes. Hash every signed region at its final address and compare it with
the signed digest. Follow the
[specification's boot-verification sequence](../spec/suf2-specification.md#92-boot-verification).

If storage is encrypted, verify the plaintext that will execute and preserve
those checked bytes through handoff. Platform-managed storage encryption and
its key state are outside SUF2; see the
[storage and recovery rules](../spec/suf2-specification.md#83-storage-and-recovery-choices).

On any failed check, enter trusted recovery rather than running the
application. Measure boot cost on the target. Rewriting the loader or trust
anchor is a separate platform threat; see the
[trust-chain requirements](../reference/trust-chain.md). The signed
`security_version` field can support a separate rollback policy only after
signature verification; product policy and protected state belong in the
[platform security considerations](../security/platform-security-considerations.md#9-rollback-and-policy-freshness).

## 5. Update entry

An update request only asks the receiver to enter update mode; it does not
authorize the package. Do not rely on a time window or double-reset gesture
as a security check. An application may request update mode, but the receiver
must still authenticate the package.

Without an eligible verified image, enter trusted recovery. Report failed
transfers. The first block that passes transport checks opens collection; a
local reset closes it, as described in section 1. After collection starts,
later package data cannot choose a new boundary, though malformed or
conflicting input can fail collection. A filesystem flush is not a boundary;
it reports storage activity, not package authenticity or completeness. The
product's recovery promise and access assumptions belong in the
[platform security
considerations](../security/platform-security-considerations.md#8-installation-power-loss-and-trusted-recovery).
Package metadata must not choose a destructive recovery policy or weaken
trusted recovery.

## 6. Keys

### Local key lookup and receiver policy

- Look up signing and encryption identifiers only in local mappings. A
  package cannot supply a trust root or trigger a default-key fallback. Follow
  the [identifier rules](../spec/suf2-specification.md#61-identifiers); the
  signing and encryption identifiers are separate namespaces.
- Keep signing private keys off the receiver. Product key custody,
  provisioning and protection of trust policy are covered by the
  [platform security considerations](../security/platform-security-considerations.md#3-key-inventory-and-trust-policy).
- Set receiver acceptance policy locally; the producer's encryption choice
  and the signature do not set it. See
  [receiver encryption policy](../spec/suf2-specification.md#93-encryption-policy).

### Package key lifetime

- Use dedicated master keys as described in the
  [encryption construction](../spec/suf2-specification.md#72-independent-block-encryption).
  Do not use them directly as cipher keys or for another protocol.
- Keep each package key and crypto context within bounded session state. If
  hardware-backed storage is used, include it in the storage plan.
- Follow the [key-cache rule](../spec/suf2-specification.md#72-independent-block-encryption).
  You can defer key derivation until encrypted blocks are processed. Keep the
  context until collection is closed and all retained encrypted work is done;
  incoming traffic must not rekey the session.

## 7. Cryptography

- Use maintained libraries, not custom primitives.
- Check public keys and low-S signatures. When using a crypto library, choose
  a verification API that expects either the message or its precomputed hash.
- Follow the
  [cryptographic construction](../spec/suf2-specification.md#7-cryptographic-construction),
  rather than an older summary or prototype. Keep cryptographic block indices
  separate from storage slots. A valid tag alone does not identify a signed
  manifest.
- Do not expose plaintext or parse a decrypted manifest until its tag passes.
  A GCM tag does not replace the manifest signature or image digest. Use
  constant-time comparisons where required.
- If encrypted verification fails, do not retry the block as signed-only.

## 8. Error handling

These are interface recommendations, not additional SUF2 requirements. When
an update fails, callers should be able to tell what failed; do not make a
failure look like a successful update.

- Distinguish malformed input, policy rejection, cryptographic failure and storage failure.
- If a storage or cryptographic operation fails, report failure rather than
  making it look successful.
- Do not export keys or provisional plaintext through virtual files or diagnostics.
- Report whether recovery preserves the old application or requires a replacement transfer.

## 9. Resource planning

Plan for the largest supported image and the most fragmented layout, not the
average package. Measure on the target when timing or peak memory matters.
The specification defines required bounds; the guidance here helps choose
storage and buffer strategies.

### Storage, memory and writes

Start with the board's actual flash layout, erase boundaries and programming
alignment. Use the
[profile bounds](../spec/suf2-specification.md#5-package-layout) to choose
chunk capacity. Out-of-order writes must preserve neighboring data. Separate
staging needs a checked local map and enough room for each slot; do not size
storage from the span between sparse image addresses.

Budget for three things: persistent image and manifest storage, working
buffers, and metadata for missing or duplicate blocks. Fragmented input can
use per-block decryption buffers, but it still needs bounded coverage and
duplicate tracking. Include flash endurance and alignment. Destructive
recovery may lose the old image; erase units that cross gaps must preserve
excluded bytes or be rejected before writing.

### Estimate storage

Use the table to estimate only the costs your strategy retains, using values
from the specification and your implementation. Count actual image chunks:
sparse layouts and short chunks cannot be sized from included-byte length
alone.

| Item | Sizing basis |
| --- | --- |
| Complete package | Physical block size times total block count |
| Compact plaintext candidate | Sum of included region lengths |
| Image fixed slots | Aligned slot stride times image chunk count |
| Per-block descriptors | Block type, index, range and local storage mapping |
| Retained manifest | Actual serialized manifest length, plus platform record overhead |
| Working manifest/decryption buffers | Protected manifest and image-chunk capacities, including crypto-port needs |
| Completeness bitmap, if used | One bit per tracked block, rounded up to whole bytes |
| Full-block fingerprints, if used | Fingerprint size times total block count |
| Additional readback context, if used | Original block details not already stored, plus the same plaintext for comparison |

The specification's
[resource estimates](../spec/suf2-specification.md#84-resource-estimates-informative)
contain numerical examples; they are separate costs, not required RAM
allocations. Buffered receivers may compare retained blocks instead of
keeping a second fingerprint array, while incremental receivers can store
conflict metadata outside RAM.

If using readback for duplicate checks, preserve the original bytes and
context until collection closes. Release duplicate-only evidence then, but
keep anything needed for processing, verification or recovery. With
platform-encrypted storage, readback must expose the same plaintext that was
originally authenticated.

## 10. Review the design

Use these questions to walk through one update from first block to application
start:

- **Input:** Are limits fixed before reception, and can blocks arrive out of
  order without bypassing completeness or duplicate checks?
- **Robustness:** Does the design define safe behavior for malformed,
  duplicated, reordered and truncated input?
- **Authorization:** Can package data install a trust root, cause a write
  outside locally authorized destinations, or select destructive recovery?
- **Commit:** Can a partial, rejected or interrupted candidate become
  bootable? Is the final image durably associated with its signed manifest
  and destination?
- **Boot:** Does every application-start path verify the installed image with
  the receiver's configured trust and target policy?
- **Failure:** Is the old image preserved when promised, or is trusted
  recovery available when it may be lost?
- **Resources:** Do flash alignment, working buffers and metadata remain
  bounded for the largest supported image and the most fragmented layout?

For product claims, platform protections and qualification evidence, use the
[platform security considerations](../security/platform-security-considerations.md).
For test procedures and evidence, use the
[support and validation page](../project/support-and-validation.md).

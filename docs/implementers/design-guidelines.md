# SUF2 secure design guidelines

Use this guide to choose a receiver design for the [SUF2 specification](../spec/suf2-specification.md). SUF2 defines the package and required checks; your bootloader chooses when to process blocks, where to store them and how to recover after failure. Protecting the loader, keys and boot policy is a platform responsibility; see [trust-chain.md](../reference/trust-chain.md).

This guide describes the sparse region-table draft, including the custom
`SUF2` first magic, typed flags 8/9/10/11, HKDF-derived package keys,
signed region addresses/lengths/digests and per-region boot verification. No current packer or
receiver implements it; dashboard encryption uses an earlier contiguous draft. See
[specification section 13](../spec/suf2-specification.md#13-open-items).

## 1. Parsing untrusted input

- Treat every incoming sector as hostile. Require the outer magic values from the specification, including `magicStart0 = 0x32465553` (`SUF2`); standard UF2 first magic is unrelated input and must be ignored. Check transport layout, flags, key identifier, count, useful length and all content padding before retaining it. Recheck buffered input when processing it.
- Configure a protected expected region count R_expected before reception; a given bootloader has fixed M_expected = 112 + 40 x R_expected, not a package-selected size. Validate U by type: images may carry 1 to 432 bytes even at global index zero, while the sole manifest must have offset zero and U = M_expected before buffering/decryption. After decryption, require R = R_expected. Require 4-byte-aligned `payloadSize` satisfying 44 + U <= payloadSize <= 476 and all-zero padding.
- Filter family ID against the protected MCU family; it identifies the target, not block type or authorization. Require exactly image flags 8/9 or manifest flags 10/11; reject earlier 0/1, 2/3, 4/5 and 6/7 before writes. Associate family/count across all blocks and master-key ID/salt among encrypted blocks. Track selection presence separately from zero-valued IDs/salts. Plaintext 8/10 blocks have zero key/salt/tag placeholders and neither derive a key nor change selection.
- Collect one update per session. Different salts detect mixed encrypted runs early, but salt matching is not signing authorization; signed-only packages have no package identifier. Exact coverage and final region digests remain mandatory, and all plaintext writes remain provisional until authorization and durable commit.
- Use checked arithmetic for offsets, lengths, counts and flash alignment. Never allocate from an unchecked count.
- Use bounded caller-owned memory and a completeness bitmap. Retain enough metadata to detect conflicting duplicates even after ciphertext is discarded; a SHA-256 fingerprint of each original block is one option.
- Accept blocks in any order. Choose whether to buffer them or process them early; validate the manifest and its association before authorization. Reject conflicting duplicates during collection.
- Type, not index, selects targetAddr interpretation: the current sole manifest has byte offset zero in local storage; image blocks carry intended addresses. Keep one global index namespace, track the manifest's index and reject a second manifest at another index. Order image descriptors by increasing global index while excluding the manifest. Check arithmetic, non-overlap, exact coverage, all global indices and every region digest before authorization. N is transport metadata; re-chunking may preserve signing.
- Local policy may permit direct writes at individually validated addresses or map chunks to candidate slots. Never allocate, erase or fill an address span merely because regions are far apart. Special configuration regions require explicit local authorization and stable readback.
- If the board knows each section's expected start, maximum length or exact size, enforce those constraints as protected local policy. Fixed count and size do not excuse range/arithmetic, signature, exact-coverage or content-digest checks.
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
2. Enforce type-specific local bounds and encryption policy before writing plaintext or parsing a manifest. Verify every encrypted block's tag before releasing decrypted bytes, including an image at index zero or a manifest at any index.
3. Keep the candidate ineligible while changing it. Retain its plaintext signed manifest separately from the installed manifest; decrypt an encrypted manifest into a bounded provisional buffer before parsing and signature checks.
4. Before authorization, verify M/R, manifest signature and policy, reconcile exact received region coverage and transport completeness, then hash each region's actual stored plaintext.
5. Verify all final destinations, durably store their exact signed region manifest and destination association, then commit eligibility last.

Validate the fixed-width 12-byte product name: 0 to 12 printable ASCII bytes, zero-padded when shorter; a full field needs no null terminator. After the first null, all remaining bytes are zero. Compare canonical bytes case-sensitively against protected accepted names without trimming or unbounded string reads. Empty names require explicit local acceptance. The 16-byte creator name instead requires a terminator and permits at most 15 printable characters. Reject invalid encoding on reception and boot. Timestamp and creator are signed information, not identity, freshness or authorization.

For a 257-byte image using recommended 256-byte splitting, place the manifest at global index 1 and deliver blocks in reverse order:

| Event | Buffer-first receiver | Incremental receiver |
| --- | --- | --- |
| Image block 2 arrives | Retain the block | Check it and store its one useful byte at image offset 256 |
| Manifest block 1 arrives | Retain the manifest; index 0 is still missing | Authenticate/decrypt and check the manifest, with signature verification optionally deferred; no commit |
| Image block 0 arrives | Close collection and process the manifest and buffered chunks | Check and store 256 bytes at image offset 0; close collection and finish all required checks |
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

- Retain the exact M-byte plaintext signed manifest, even if transport was encrypted. Its signed region table supplies all boot ranges and digests; no separate transport chunk map or splitting rule is required at final addresses.
- Check M/R against configured M_expected/R_expected, names, region order/ranges, any expected starts/length constraints, product policy and low-S signature. Hash exactly L_j installed bytes at each signed S_j using raw SHA-256, excluding gaps and padding. Every region must match D_j; do not hash concatenated regions or earlier descriptor-stream domains.
- Validate every read range before access. Ensure excluded bytes cannot become unverified executable firmware or boot-critical firmware data without an independently trusted mechanism.
- No transit ciphertext, salt, nonce, tag, master key or derived package key is needed for boot checks.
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
- Provision both signing and AES key IDs as unsigned 32-bit little-endian integers with protected ID-to-key mappings. Allow AES ID zero on encrypted blocks when provisioned; flags determine encryption, not the ID. Reject zero signing IDs, unknown selections and duplicate IDs within either namespace. Signing and AES namespaces are separate; IDs need not be globally unique or derived from key hashes. Use consistent assignments across producers and receiving devices.
- The signing-key identifier belongs to the manifest. Per-block encryption selection and AES-key identifier belong only to transport. A producer can choose none, firmware only, all blocks or a selected mixture. Store receiver acceptance separately in protected policy: optional, firmware-required, all-block-required or plaintext-only; the signature does not enforce it.
- Provision uniformly random 32-byte master keys dedicated to this HKDF profile. Never use a master key directly for AES-GCM or another protocol; derive the package key with the specified SHA-256 Extract/Expand and domain-separated info.
- The committed keys are deliberately public test fixtures; production configurations must not trust them.
- Key rotation and revocation are not part of this draft.
- Generate one fresh CSPRNG salt per encryption run and repeat it in every encrypted block. Construct nonces as global little-endian blockNo followed by eight zero bytes; never restart numbering by type, accept salt/nonce overrides or encrypt an index twice. On failure, start a fresh run. Copying existing ciphertext is not re-encryption.
- Renaming a master-key ID does not make salt reuse safe. Changing content, a signature, encryption coverage, chunking or authenticated headers requires a new salt and re-encryption of all encrypted blocks. No cross-tool block-invocation ledger is required for this derived-key construction; salt-collision risk and per-derived-key GCM limits still apply.
- One extracted shared master key exposes all its derived package keys and permits creation of GCM tags; derivation provides no forward secrecy and must not permit image authorization without a signing key.

## 7. Cryptography

- Use maintained libraries, not custom primitives.
- Check public keys and low-S signatures, and distinguish message versus prehash APIs.
- Build block AAD exactly as specified: `SUF2-PACKAGE-BLOCK-AEAD`, full typed flags, actual MCU `familyID`, global `blockNo`, type-specific `targetAddr`, salt and all other required fields. It remains 68 bytes. Never substitute an image ordinal/per-type index for blockNo. Require exact signed-region coverage and all region digests; valid tags alone do not identify one manifest. Changed flags/numbering or re-chunking require a fresh salt and complete encrypted-block rebuild.
- Do not expose plaintext or parse a decrypted manifest before tag verification. GCM does not replace the manifest signature or final image digest. Use appropriate constant-time comparisons.
- Never retry failed encrypted verification as signed-only.

## 8. Error handling

- Distinguish malformed input, policy rejection, cryptographic failure and storage failure.
- A callback that did not perform its operation must not report success.
- Do not export keys or provisional plaintext through virtual files or diagnostics.
- Report whether recovery preserves the old application or requires a replacement transfer.

## 9. Resource planning

- Derive board flash maps from actual loader size, erase boundaries and program alignment.
- Recommend 256-byte image chunks because they fit common flash programming pages, but do not treat this as a format requirement, flash erase sector or universal program unit. Image chunks may carry up to 432 bytes and may have mixed lengths. Out-of-order writes must preserve already received neighboring chunks; use bounded read-modify-program buffers and erase tracking as the flash requires.
- Size the bitmap, duplicate tracking, manifest and decryption buffer independently of image storage. Derive the fixed manifest buffer from configured R_expected, not received R. Document image-chunk capacity C and reject oversized chunks before processing. Encrypted-manifest plaintext buffers must cover max(C, M_expected); a four-region bootloader has M_expected = 272. Incremental processing avoids an image-sized ciphertext cache, not all image-dependent metadata.
- Separate staging uses a local mapping, not the address span. Simple global-index slots use offset S x b_i and capacity S x (N + 1), leaving the manifest slot unused; S >= C and full-size C = 432. This works before the manifest index is known. A compact N-slot layout needs a validated index-to-slot map and cannot guess image ordinals from global indices. Slots of 256 bytes require C <= 256. Destructive recovery avoids separate staging at the cost of old-image preservation.
- A global-index address/length array needs 8 x (N + 1) bytes with one unused manifest entry. Compact N-entry maps additionally need index/slot association metadata. Boot at final addresses needs only fixed M_expected-byte signed region storage, independent of N or the manifest's former index. Many short chunks increase metadata cost.
- Erase/program units crossing gaps must preserve excluded bytes or be rejected before destructive writes. A signed sparse image does not override loader, key, configuration or recovery policy.
- Report maximum image size, metadata cost and flash endurance limits per integration.
- On RP2040/RP2350, erase/program run from RAM with XIP unavailable; account for interrupts and the second core.

These examples use recommended 256-byte splitting for contiguous 64 KiB (N = 256) and 1 MiB (N = 4,096) images. Other chunking policies and sparse images use their actual N; do not derive it from L alone:

| Item | 64 KiB image | 1 MiB image |
| --- | --- | --- |
| Complete SUF2 package, including manifest block | 131,584 bytes | 2,097,664 bytes |
| Compact plaintext candidate, useful bytes only | 65,536 bytes | 1,048,576 bytes |
| Global-index fixed slots with C = S = 432, one unused manifest slot, before alignment overhead | 111,024 bytes | 1,769,904 bytes |
| Global-index address/length array, one unused manifest entry; not required at final-address boot | 2,056 bytes | 32,776 bytes |
| Retained one-region signed manifest, excluding platform record overhead | 152 bytes | 152 bytes |
| One completeness bitmap for all blocks | 33 bytes | 513 bytes |
| SHA-256 fingerprint for every original block, if this strategy is used | 8,224 bytes | 131,104 bytes (128 KiB plus 32 bytes) |

These are separate costs, not a mandatory RAM allocation. Buffered receivers can compare retained original blocks instead of storing a second fingerprint array. Incremental receivers can keep conflict metadata in suitable storage rather than RAM. Account for separate processing progress if receipt and processing are deferred, and for storage alignment and endurance.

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

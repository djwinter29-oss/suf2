# SUF2 secure design guidelines

Use this guide to choose a receiver design for the [SUF2 specification](../spec/suf2-specification.md). SUF2 defines the package and required checks; your bootloader chooses when to process blocks, where to store them and how to recover after failure. Protecting the loader, keys and boot policy is a platform responsibility; see [trust-chain.md](../reference/trust-chain.md).

This guide describes the sparse region-table draft, including the custom
`SUF2` first magic, typed flags 8/9/10/11, HKDF-derived package keys,
signed region addresses/lengths/digests and per-region boot verification. No current packer or
receiver implements it; dashboard encryption uses an earlier contiguous draft. See
[specification section 13](../spec/suf2-specification.md#13-open-items).

## 1. Parsing untrusted input

- Treat every incoming sector as hostile. Require the outer magic values from the specification, including `magicStart0 = 0x32465553` (`SUF2`); standard UF2 first magic is unrelated input and must be ignored. Check transport layout, flags, key identifier, count, useful length and all content padding before retaining it. Recheck buffered input when processing it.
- Configure protected 1 <= R_max <= 4 before reception and allocate fixed capacity M_max = 120 + 40 x R_max, up to 280 bytes. Accept any 1 <= R <= R_max; do not resize from input. Validate U by type: images carry 1 to 432 bytes at indices 1 ... N; the manifest requires index/offset zero and an allowed U within M_max before buffering/decryption. After decryption, require U = M = 120 + 40 x R before table/signature offsets. Require 4-byte-aligned `payloadSize` satisfying 44 + U <= payloadSize <= 476 and all-zero padding.
- Filter outer family ID against the protected MCU family; this early match is not authorization. Require the signed manifest familyID to equal every collected block's family and protected target configuration before authorization, and recheck the retained signed family at boot. Family identifies the target, not block type. Require exactly image flags 8/9 or manifest flags 10/11 with matching index rules; reject earlier 0/1, 2/3, 4/5 and 6/7 before writes. Associate family/count across all blocks and nonzero master-key ID/exact salt among encrypted blocks. Track selection presence separately from the salt; all-zero generated salts remain valid. Plaintext 8/10 blocks have zero placeholders and neither derive a key nor change selection/cache.
- Collect one update per session. Different salts detect mixed encrypted runs early, but salt matching is not signing authorization; signed-only packages have no package identifier. Exact coverage and final region digests remain mandatory, and all plaintext writes remain provisional until authorization and durable commit.
- Use checked arithmetic for offsets, lengths, counts and flash alignment. Never allocate from an unchecked count.
- Use bounded caller-owned memory and a completeness bitmap. Retain enough metadata to detect conflicting duplicates even after ciphertext is discarded; a SHA-256 fingerprint of each complete original block is one option. Do not replace it with the GCM tag: changed ciphertext or payloadSize can retain a tag, and tags are not collision-resistant full-block fingerprints.
- Accept blocks in any order. Choose whether to buffer them or process them early; validate the manifest and its association before authorization. Reject conflicting duplicates during collection.
- Type selects targetAddr interpretation and must agree with the index: manifest zero has byte offset zero in local storage; images 1 ... N carry intended addresses. Keep one global index namespace and order image descriptors by i. Check arithmetic, non-overlap, exact coverage, all global indices and every region digest before authorization. N is transport metadata; re-chunking may preserve signing.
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
2. Enforce type/index agreement, local bounds and encryption policy before writing plaintext or parsing a manifest. Verify every encrypted block's tag before releasing decrypted bytes, including manifest zero and images arriving before it.
3. Keep the candidate ineligible while changing it. Retain its plaintext signed manifest separately from the installed manifest; decrypt an encrypted manifest into a bounded provisional buffer before parsing and signature checks.
4. Before authorization, verify M/R, manifest signature and policy, require signed familyID to match every collected block and the protected target, reconcile exact received region coverage and transport completeness, then hash each region's actual stored plaintext.
5. Verify all final destinations, durably store their exact signed region manifest and destination association, then commit eligibility last.

Validate the fixed-width 12-byte product name: 0 to 12 printable ASCII bytes, zero-padded when shorter; a full field needs no null terminator. After the first null, all remaining bytes are zero. Compare canonical bytes case-sensitively against protected accepted names without trimming or unbounded string reads. Empty names require explicit local acceptance. The 16-byte creator name instead requires a terminator and permits at most 15 printable characters. Reject invalid encoding on reception and boot. Timestamp and creator are signed information, not identity, freshness or authorization.

For a 257-byte image using recommended 256-byte splitting, deliver blocks in reverse order with manifest zero arriving last:

| Event | Buffer-first receiver | Incremental receiver |
| --- | --- | --- |
| Image block 2 arrives | Retain the block | Check it and store its one useful byte at image offset 256 |
| Image block 1 arrives | Retain the block; manifest zero is still missing | Check and store 256 bytes at image offset 0; no commit |
| Manifest block 0 arrives | Close collection and process the manifest and buffered chunks | Authenticate/decrypt and check bounded M/R and the manifest; finish all required checks |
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
- Check bounded M/R consistency against configured M_max/R_max, signed familyID against protected target configuration, names, region order/ranges, any expected starts/length constraints, product policy and low-S signature. Hash exactly L_j installed bytes at each signed S_j using raw SHA-256, excluding gaps and padding. Every region must match D_j; do not hash concatenated regions or earlier descriptor-stream domains.
- Retain signed security_version. Only after signature verification may a separately specified platform rollback policy use it. Its presence does not supply protected persistent state, counter advancement or interruption-safe install/boot enforcement; those remain out of scope.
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
- Provision both signing and AES key IDs as unsigned 32-bit little-endian integers from 1 to 0xFFFFFFFF with protected ID-to-key mappings. Reject zero assignments/selections, unknown IDs and duplicate IDs within either namespace. Plaintext transport uses ID zero only as an unused placeholder, never a lookup. Signing and AES namespaces are separate; IDs need not be globally unique or derived from key hashes. Use consistent assignments across producers and receiving devices.
- The signing-key identifier belongs to the manifest. Per-block encryption selection and AES-key identifier belong only to transport. A producer can choose none, firmware only, all blocks or a selected mixture. Store receiver acceptance separately in protected policy: optional, firmware-required, all-block-required or plaintext-only; the signature does not enforce it.
- Provision uniformly random 32-byte master keys dedicated to this HKDF profile. Never use a master key directly for AES-GCM or another protocol; derive the package key with the specified SHA-256 Extract/Expand and domain-separated info.
- Bind the first encrypted block's nonzero ID and exact salt; derive and cache K_pkg once on first encrypted processing. Require equality before every later encrypted use, without selecting or deriving another key. Plaintext blocks leave the cache unchanged; reset discards it. Buffering may defer derivation, and signed-only sessions perform none. Account for the cached key and library context as bounded session memory.
- The committed keys are deliberately public test fixtures; production configurations must not trust them.
- Key rotation and revocation are not part of this draft.
- Generate one fresh CSPRNG salt per encryption run and repeat it in every encrypted block. Construct nonces as global little-endian blockNo followed by eight zero bytes; never restart numbering by type, accept salt/nonce overrides or encrypt an index twice. On failure, start a fresh run. Copying existing ciphertext is not re-encryption.
- Renaming a master-key ID does not make salt reuse safe. Changing content, a signature, encryption coverage, chunking or authenticated headers requires a new salt and re-encryption of all encrypted blocks. No cross-tool block-invocation ledger is required for this derived-key construction; salt-collision risk and per-derived-key GCM limits still apply.
- One extracted shared master key exposes all its derived package keys and permits creation of GCM tags; derivation provides no forward secrecy and must not permit image authorization without a signing key.

## 7. Cryptography

- Use maintained libraries, not custom primitives.
- Check public keys and low-S signatures, and distinguish message versus prehash APIs.
- Build block AAD exactly as specified: `SUF2-PACKAGE-BLOCK-AEAD`, full typed flags, actual MCU `familyID`, global `blockNo`, type-specific `targetAddr`, salt and all other required fields. It remains 68 bytes. Manifest nonce index is zero; image nonce index is i, never its zero-based slot i - 1. Require exact signed-region coverage and all region digests; valid tags alone do not identify one manifest. Changed flags/numbering or re-chunking require a fresh salt and complete encrypted-block rebuild.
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
- Size the bitmap, duplicate tracking, manifest and decryption buffer independently of image storage. Derive fixed manifest capacity from configured R_max, not received R. Document image-chunk capacity C and reject oversized chunks before processing. Encrypted-manifest plaintext buffers must cover max(C, M_max); R_max = 4 needs M_max = 280. Incremental processing avoids an image-sized ciphertext cache, not all image-dependent metadata.
- Separate staging uses a local mapping, not the address span. After checking 1 <= i <= N, fixed slots use offset S x (i - 1) and capacity S x N; S >= C and full-size C = 432. This works before manifest arrival, without an unused manifest slot or extra index-to-slot map. Slots of 256 bytes require C <= 256. Destructive recovery avoids separate staging at the cost of old-image preservation.
- An image address/length array needs 8 x N bytes indexed by i - 1. Boot at final addresses needs only the exact M-byte signed manifest within M_max capacity, independent of N. Many short chunks increase metadata cost.
- Erase/program units crossing gaps must preserve excluded bytes or be rejected before destructive writes. A signed sparse image does not override loader, key, configuration or recovery policy.
- Report maximum image size, metadata cost and flash endurance limits per integration.
- On RP2040/RP2350, erase/program run from RAM with XIP unavailable; account for interrupts and the second core.

These examples use recommended 256-byte splitting for contiguous 64 KiB (N = 256) and 1 MiB (N = 4,096) images. Other chunking policies and sparse images use their actual N; do not derive it from L alone:

| Item | 64 KiB image | 1 MiB image |
| --- | --- | --- |
| Complete SUF2 package, including manifest block | 131,584 bytes | 2,097,664 bytes |
| Compact plaintext candidate, useful bytes only | 65,536 bytes | 1,048,576 bytes |
| Image fixed slots with C = S = 432, before alignment overhead | 110,592 bytes | 1,769,472 bytes |
| Image address/length array; not required at final-address boot | 2,048 bytes | 32,768 bytes |
| Retained one-region signed manifest, excluding platform record overhead | 160 bytes | 160 bytes |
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

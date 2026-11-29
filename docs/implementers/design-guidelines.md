# SUF2 secure design guidelines

Use this guide to choose a receiver design for the [SUF2 specification](../spec/suf2-specification.md). SUF2 defines the package and required checks; your bootloader chooses when to process blocks, where to store them and how to recover after failure. Protecting the loader, keys and boot policy is a platform responsibility; see [trust-chain.md](../reference/trust-chain.md).

This guide describes the revised per-block transport draft. Current receiver
prototypes have not migrated; dashboard encryption is experimental. See
[specification section 13](../spec/suf2-specification.md#13-open-items).

## 1. Parsing untrusted input

- Treat every UF2 sector as hostile. Check transport layout, flags, key identifier, count, useful length, content padding and the 152-byte reserved zero tail before retaining it. Recheck buffered input when processing it.
- Require revised flags 2/3 in every block and reject previous flags 0/1 before candidate writes. Associate the package ID and count across all blocks, but require a matching nonzero AES-key ID only among encrypted blocks. Plaintext blocks have zero key, nonce and tag.
- Use checked arithmetic for offsets, lengths, counts and flash alignment. Never allocate from an unchecked count.
- Use bounded caller-owned memory and a completeness bitmap. Retain enough metadata to detect conflicting duplicates even after ciphertext is discarded; a SHA-256 fingerprint of each original block is one option.
- Accept blocks in any order. Choose whether to buffer them or process them early; validate the manifest and its association before authorization. Reject conflicting duplicates during collection.
- Block 0 has `targetAddr = 0`; choose its manifest storage locally. Image blocks carry execution base + 256 x k, as in UF2. Check address arithmetic and require a consistent implied base, then confirm it against the signed manifest. Local policy may permit direct writes at validated addresses or map them to staging or an inactive slot; never write using unchecked addresses.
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
2. Enforce local bounds and encryption policy before writing plaintext or parsing a manifest. Verify each encrypted block's tag before releasing decrypted bytes, including block 0.
3. Keep the candidate ineligible while changing it. Retain its plaintext signed manifest separately from the installed manifest; decrypt an encrypted manifest into a bounded provisional buffer before parsing and signature checks.
4. Before authorization, verify the manifest, policy, block counts and lengths, then compare the complete plaintext with the signed hash.
5. Verify the final destination, durably store its matching manifest and association, then commit eligibility last.

For a 257-byte image delivered in reverse order:

| Event | Buffer-first receiver | Incremental receiver |
| --- | --- | --- |
| Block 2 arrives | Retain the block | Check it and store its one useful byte at image offset 256 |
| Block 1 arrives | Retain the block | Check it and store 256 bytes at image offset 0 |
| Manifest block 0 arrives | Close collection; authenticate/decrypt if encrypted, verify the manifest and process buffered chunks | Close collection; authenticate/decrypt if encrypted, verify the manifest and previously processed chunks' addresses and lengths |
| Final checks pass | Verify the stored candidate and final destination, then commit | Verify the stored candidate and final destination, then commit |

Neither receiver may commit before the last row. Document the chosen strategy and what happens if a check or write fails; supporting every strategy is not required.

## 3. Interruption safety

- Before modifying a bootable destination, durably invalidate eligibility or ensure trusted boot verification rejects incomplete states.
- A reset discards reception completeness. A new receiving session needs the manifest and every chunk again; old candidate bytes do not count as received.
- Journals are optional platform mechanisms. Validate every field; neither a journal nor a completeness bitmap authorizes firmware.
- Installation recovery is separate from reception. A complete stored candidate and its manifest may be reused after re-authentication under current policy; partial reception needs a fresh transfer. See [specification section 8.3](../spec/suf2-specification.md#83-storage-and-recovery-choices).
- Make the verified image, exact signed manifest and their destination association durable before eligibility. The record layout is a platform choice; interrupted commits must preserve this invariant.
- Test interruption before and after destructive writes and commit. Old-image preservation depends on the chosen strategy; independent recovery is required when the old image can be lost.

## 4. Boot verification

- Retain the exact plaintext signed manifest, even if it arrived encrypted, and verify it and the installed plaintext on every boot.
- Hash exactly the signed image length, excluding flash padding.
- No transit ciphertext, nonce, tag or AES key is needed for boot checks.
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
- The signing-key identifier belongs to the manifest. Per-block encryption selection and AES-key identifier belong only to transport. A producer can choose none, firmware only, all blocks or a selected mixture. Store receiver acceptance separately in protected policy: optional, firmware-required, all-block-required or plaintext-only; the signature does not enforce it.
- Use dedicated SUF2 AES keys so nonce management and lifetime accounting stay within the boundary defined by the specification.
- The committed keys are deliberately public test fixtures; production configurations must not trust them.
- Key rotation and revocation are not part of this draft.
- Follow the nonce and shared lifetime-budget rules in [specification section 7.2](../spec/suf2-specification.md#72-independent-block-encryption). Count encryptions, including encrypted manifests, not downloads; the worked example shows how block coverage affects the budget.
- One extracted shared AES key exposes its packages and permits creation of GCM tags, but must not permit authorization of an image without a signing key.

## 7. Cryptography

- Use maintained libraries, not custom primitives.
- Check public keys and low-S signatures, and distinguish message versus prehash APIs.
- Build block AAD exactly as specified: `SUF2-BLOCK-AEAD`, the actual `blockNo` (including 0 for the manifest), `targetAddr` and the other required fields. Do not reuse old chunk-index AAD. Check the claimed package identifier, addresses and lengths against the plaintext signed manifest during processing.
- Do not expose plaintext or parse a decrypted manifest before tag verification. GCM does not replace the manifest signature or final image digest. Use appropriate constant-time comparisons.
- Never retry failed encrypted verification as signed-only.

## 8. Error handling

- Distinguish malformed input, policy rejection, cryptographic failure and storage failure.
- A callback that did not perform its operation must not report success.
- Do not export keys or provisional plaintext through virtual files or diagnostics.
- Report whether recovery preserves the old application or requires a replacement transfer.

## 9. Resource planning

- Derive board flash maps from actual loader size, erase boundaries and program alignment.
- A 256-byte chunk aligns with common flash programming pages, but is not a flash erase sector or universally a program unit. Out-of-order writes must preserve already received neighboring chunks; use bounded read-modify-program buffers and erase tracking as the flash requires.
- Size the bitmap, duplicate tracking, manifest and decryption buffer independently of image storage. Incremental processing avoids an image-sized ciphertext cache, not all image-dependent metadata.
- Separate staging requires another image-sized region; an inactive slot can be the final destination. Destructive recovery avoids that region at the cost of old-image preservation.
- Report maximum image size, metadata cost and flash endurance limits per integration.
- On RP2040/RP2350, erase/program run from RAM with XIP unavailable; account for interrupts and the second core.

These examples show the image-dependent costs for a 64 KiB image (N = 256 chunks) and a 1 MiB image (N = 4,096 chunks):

| Item | 64 KiB image | 1 MiB image |
| --- | --- | --- |
| Complete UF2 package, including manifest block | 131,584 bytes | 2,097,664 bytes |
| Plaintext candidate | 65,536 bytes | 1,048,576 bytes |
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
- Does final verification hash actual plaintext storage in image order?
- Do flash alignment and duplicates preserve previously received chunks?
- Is the loss/preservation behavior documented, and is recovery independent when required?
- Is every boot verified, and are keys and policy protected by the platform?
- Does eligibility become durable only after the image and its matching manifest are durable?

# SUF2 specification

SUF2 (Secured UF2) adds firmware authentication to UF2. A package contains one signed manifest block and image blocks carrying up to 256 bytes each. Blocks may arrive in any order.

The manifest identifies the firmware and contains its SHA-256 hash. Before every application start, the device verifies its ECDSA P-256 signature, checks local policy and compares the installed image with the signed hash. Receiving or writing bytes does not authorize them to run.

**This specification defines a format and the checks a device must make. It does not define a secure bootloader.** Each integrator chooses the processing, storage and encryption policy that fits the product. The bootloader and platform enforce the checks and protect the trust chain.

> **Draft:** this contract is not frozen. The dashboard experimentally emits revised encrypted transport; current firmware and CLI packers have not migrated. The dashboard does not enforce the shared AES-key lifetime budget. Prototype compatibility and remaining design work are listed in [section 13](#13-open-items).

```mermaid
flowchart TB
    subgraph file["SUF2 file: N + 1 UF2 blocks of 512 bytes, any arrival order"]
        direction LR
        b0["Block 0: signed manifest"] ~~~ bx["Image blocks ..."] ~~~ bn["Block N: last chunk"]
    end
    subgraph block["Every UF2 block"]
        direction LR
        h["UF2 header: 32 bytes"] ~~~ p["Transport header: 68 bytes"] ~~~ c["Manifest or image: 256 bytes"] ~~~ r["Reserved zeros: 152 bytes"] ~~~ e["End magic: 4 bytes"]
    end
    file --> block
```

## 1. Scope

This document defines the wire format, cryptographic construction and receiver requirements. Optional AES-256-GCM protects each selected block's content in transit, including the manifest; installed firmware and its retained signed manifest are plaintext. Local encryption policy is defined in [section 9.3](#93-encryption-policy). Key distribution, anti-rollback and resumed reception are outside its scope.

Receivers MAY buffer the complete package, stage encrypted blocks, process chunks incrementally, or combine these approaches. Arrival order does not require processing order. Destinations may be plaintext staging, an inactive application slot, or an application area overwritten under a local recovery policy.

These choices do not change the mandatory checks: receivers MUST enforce local bounds, verify each encrypted block before releasing its plaintext or parsing a decrypted manifest, and verify the manifest, local policy and complete installed image before committing boot eligibility. Loaders MUST verify the retained manifest and installed image on every boot. No strategy may make incomplete or unverified firmware bootable.

Platform responsibilities, including protection of the loader, keys and policy, are defined in [trust-chain.md](../reference/trust-chain.md). Storage and interruption requirements are in [section 8.3](#83-storage-and-recovery-choices).

For the security rationale, see [security-design.md](../security/security-design.md). For choosing a receiver strategy, see [design-guidelines.md](../implementers/design-guidelines.md).

## 2. Conventions

Requirement words MUST, MUST NOT, SHOULD and MAY are used in the RFC 2119 sense.

- `u32` is an unsigned 4-byte little-endian integer, as in UF2.
- `bytes[n]` is a string of n bytes, stored and hashed in the order shown. Magic values, identifiers, nonces, digests and tags are byte strings. The signature holds two big-endian integers ([section 7](#7-cryptographic-construction)).
- `x[a..b]` means bytes a to b of `x`, inclusive; `||` means concatenation. Quoted strings represent ASCII bytes without a terminator.
- Reserved fields and flag bits MUST be zero and MUST be rejected if nonzero.
- A receiver MUST reject values not defined by this contract. There is no metadata extension or algorithm-selection mechanism.
- **Ignore:** discard input without an error or session change. This applies to unrelated sectors and identical duplicates after collection closes.
- **Reject:** an applicable format, association, policy, cryptographic or storage check fails; report the cause and fail the uncommitted session.
- **Drop and report:** discard incoming SUF2 input without changing a closed or failed session. [Section 8.2](#82-sessions) determines which action applies.

Terms:

- **Plaintext image:** the complete application bytes whose SHA-256 digest is signed.
- **Stored content:** the useful manifest or image bytes carried in one block, either plaintext or ciphertext according to that block's transport flags. Padding, nonce and tag are not content bytes.
- **Stored chunk:** stored content belonging to an image block.
- **Signed-only package:** every block carries plaintext; authentication is still mandatory.
- **Mixed package:** some blocks carry ciphertext and others carry plaintext.
- **Fully encrypted package:** every block's useful content is encrypted, including the manifest. UF2 and transport headers remain plaintext.
- **Producer:** the tool that builds and signs a package.
- **Receiver:** the device code that collects and verifies an update. The **loader** checks the installed image before starting it.
- **Session:** collection of blocks for one package.
- **Received block:** a block whose transport checks passed and whose content is retained, either as the original block or as successfully processed content with conflict-detection metadata. Receipt alone does not imply cryptographic validity.
- **Processed chunk:** an image chunk whose applicable checks, including its GCM tag if encrypted, have passed and whose plaintext has been stored successfully.
- **Candidate:** the plaintext image being collected, whether in staging or an application destination. It is not bootable until final verification and commit.
- **Boot eligibility:** platform-controlled state allowing a complete, verified image to be considered for boot; it never replaces per-boot verification.

## 3. UF2 transport profile

SUF2 keeps the 512-byte block, 32-bit little-endian header fields and three magic numbers from the [upstream UF2 specification](https://github.com/microsoft/uf2). A UF2 block is a SUF2 block when its `familyID present` flag is set and its family ID is the SUF2 family ID.

SUF2 preserves UF2 image-address semantics, but uses its own payload layout in both signed-only and encrypted packages. A SUF2-aware receiver is required.

| UF2 field | SUF2 rule |
| --- | --- |
| flags | Exactly `not main flash` (0x00000001) and `familyID present` (0x00002000): 0x00002001 |
| familyID | 0x1E0424ED; identifies SUF2, not an MCU family |
| targetAddr | 0 for block 0; execution base + 256 x k for image chunk k |
| payloadSize | 476 |
| blockNo | 0 for the manifest; k + 1 for image chunk k |
| numBlocks | N + 1, where N = ceil(L / 256) |

The SUF2 payload layout is below. Offsets are relative to the start of UF2 `data`, which begins at byte 32 of the complete block.

| Group | Offset | Type | Field |
| --- | --- | --- | --- |
| Package association | 0 | bytes[16] | Package identifier |
| Format | 16 | u32 | Transport flags: 2 for plaintext content, 3 for encrypted content |
| Keys | 20 | bytes[16] | Encryption-key identifier; zero for plaintext content |
| Content length | 36 | u32 | Useful content length, U |
| Encryption | 40 | bytes[12] | Per-block nonce; zero for plaintext content |
| Encryption | 52 | bytes[16] | Per-block GCM tag; zero for plaintext content |
| Content | 68 | bytes[256] | Manifest or stored image chunk, zero-padded to 256 bytes |
| Reserved | 324 | bytes[152] | Reserved; all bytes MUST be zero |

Receivers MUST reject a nonzero reserved tail before processing content. The tail is excluded from image hashes and GCM input.

Block 0 carries the complete signed manifest, with U = 256, either as plaintext or as 256 ciphertext bytes. Its encryption choice is independent of every image block. If encrypted, the receiver MUST authenticate and decrypt it before parsing the manifest, checking its signature or recomputing its package identifier.

**Where block 0 is stored is a bootloader choice.** Local policy selects its reception buffer and retained manifest location; package addresses do not. The received manifest MUST remain separate from the installed manifest until verified commit. Boot verification retains only the exact 256-byte signed manifest, not the complete UF2 block.

Producers MUST set `targetAddr` to zero in block 0; receivers MUST reject a nonzero manifest address under the session rules in [section 8.2](#82-sessions). Zero is not an instruction to write the manifest at address zero.

**Image blocks carry their intended addresses, as in UF2.** Producers MUST use the addresses in [section 5](#5-package-layout), whether chunks are encrypted or not. `targetAddr` identifies the first useful plaintext byte, not the transport header or ciphertext storage. Receivers MUST validate it under [sections 4](#4-package-association) and [5](#5-package-layout) before using the storage mapping in [section 8.3](#83-storage-and-recovery-choices).

Transport flags MUST be exactly 2 or 3. Bit 1 is the mandatory discriminator for this draft revision; bit 0 selects encryption of this block's content. This is a fixed contract, not an optional extension or negotiation mechanism. Values 0 and 1 belong to the previous transport draft and MUST be rejected before content processing; all other values MUST also be rejected.

Plaintext blocks (flags 2) MUST have a zero encryption-key identifier, nonce and tag. Encrypted blocks (flags 3), including an encrypted manifest, MUST have a nonzero encryption-key identifier and carry their own nonce and GCM tag. All encrypted blocks in one package MUST select the same AES-key identifier; plaintext blocks still carry zero. None of these fields is signed.

The family ID was picked at random and was not in the upstream list at the time; registering it is still an open item.

The `not main flash` flag tells legacy UF2 loaders that honor it to skip SUF2 blocks. It is not a compatibility guarantee.

## 4. Package association

Every block carries the same 16-byte **package identifier**, the first 16 bytes of SHA-256 over the complete plaintext 256-byte signed manifest, including its signature. It is never computed over ciphertext. The identifier is only a routing label, not authentication.

The identifier names one exact signed manifest, not an encrypted file or firmware version. Repackaging that manifest keeps the identifier; a different signature may change it.

The receiver MUST require the same package identifier and `numBlocks` in every block of a session. Transport flags MAY differ between blocks. The first encrypted block establishes the session's nonzero AES-key identifier; every subsequent encrypted block MUST use that identifier. Plaintext blocks carry a zero key identifier and neither establish nor change the session's AES-key selection.

When it processes block 0, the receiver MUST first authenticate and decrypt its content if encrypted, then recompute the package identifier over the plaintext signed manifest and check that the block count and chunk lengths match the signed image length. The transport's claimed package identifier is available as AAD before decryption; it is not trusted until recomputed and checked. A receiver that buffers blocks may do this later, but MUST finish before authorization. Two different plaintext signed manifests in one session MUST fail collection.

Every image block implies an execution base: `targetAddr - 256 x k`. Receivers MUST reject subtraction underflow and require the same implied base in every image block. When processing the manifest, they MUST require this base to equal its signed execution base, including for blocks received earlier. Block 0's zero address does not contribute to this calculation.

Until the manifest has been checked, these values are only claims. They allow bounded provisional writes at locally chosen offsets, nothing more.

## 5. Package layout

An image of L bytes is split into N = ceil(L / 256) chunks. L MUST be nonzero. The package contains one manifest block and N image blocks:

| blockNo | targetAddr | Image offset | Useful bytes |
| --- | --- | --- | --- |
| 0 | 0 | Not image data | 256-byte manifest |
| k + 1, for k = 0 ... N - 1 | Execution base + 256 x k | 256 x k | min(256, L - 256 x k) |

In every block, `numBlocks` MUST equal N + 1. Every non-final image block MUST have U = 256; the final image block MUST have 1 <= U <= 256. All content after U MUST be zero. Padding is excluded from the plaintext digest and GCM input and MUST be checked before processing a block.

Address calculations MUST NOT wrap: each `targetAddr` MUST fit u32, and the last useful byte of a chunk (`targetAddr + U - 1`) MUST be no greater than `0xFFFFFFFF`. The complete signed image range MUST fit the same address space. Use checked or wider arithmetic; do not truncate overflowing values.

Before the manifest is verified, the receiver can still bound writes using the transport fields:

- **Minimum length:** 256 x (numBlocks - 2) + 1. It MUST fit fixed local image and storage limits before any image write.
- **Claimed length:** 256 x (numBlocks - 2) + U of the final block. It MUST fit those limits before the final chunk is written, and MUST equal the signed L during manifest processing.
- **Each chunk:** its offset and useful length MUST fit local limits before it is written.
- **Execution address:** the implied base and useful address range MUST satisfy local execution-address policy before plaintext writes, even if the manifest has not arrived. This is only a provisional check; the signed manifest must later confirm the base and length.

For a 257-byte image with execution base `0x08000000`, the package has three blocks (1,536 bytes). A receiver using staging at `0x20000000` would map them as follows:

| Block | Useful content | targetAddr | Example staging address |
| --- | --- | --- | --- |
| 0 | 256-byte manifest | `0` | Bootloader-selected manifest buffer |
| 1 | 256 image bytes | `0x08000000` | `0x20000000` |
| 2 | 1 image byte | `0x08000100` | `0x20000100` |

Block 2 has 255 content-padding zeros; every block has the reserved tail from [section 3](#3-uf2-transport-profile). Encryption changes neither the useful lengths nor the addresses. The staging addresses are examples, not package fields.

A package is 512 x (1 + ceil(L / 256)) bytes, about twice the image size for large images. The 256-byte chunk keeps offsets simple and lines up with common flash programming pages. UF2 does not require this size, and each platform still has to handle its own erase and program alignment.

This overhead is accepted in favor of simplicity for the primary USB-update use case; see [the format rationale](../why-suf2.md#why-use-uf2).

Producers SHOULD emit blocks in ascending order. Receivers MUST accept any order, including the highest-numbered block first. Neither USB delivery nor filesystem write order establishes image order.

## 6. Manifest (256 bytes)

Offsets are relative to the start of the plaintext manifest, carried as plaintext or ciphertext at UF2 data[68..323] in block 0.

| Group | Offset | Type | Field |
| --- | --- | --- | --- |
| Format | 0 | bytes[8] | Manifest magic, ASCII `SUF2MFST` (53 55 46 32 4D 46 53 54) |
| Image identity | 8 | bytes[16] | Product identifier |
| Image identity | 24 | u32 | Load address: intended execution base |
| Image identity | 28 | u32 | Plaintext image length, L |
| Keys | 32 | bytes[16] | Signing-key identifier |
| Digest | 48 | bytes[32] | SHA-256 of the complete plaintext image |
| Reserved | 80 | bytes[112] | Reserved |
| Signature | 192 | bytes[64] | ECDSA signature, r followed by s |

The authorization fields are contiguous. Unused space is collected in one reserved range before the signature, keeping the manifest at 256 bytes.

Rules:

- Producers MUST write zero to every reserved byte; receivers MUST reject nonzero values.
- The load address is the intended execution base, not an entry point or physical staging/installation address. Producers MUST use the image's intended execution base.
- The receiver MUST check the product identifier, execution base and length against local policy. [Section 4](#4-package-association) binds image addresses to this base; [section 8.3](#83-storage-and-recovery-choices) governs storage mapping.

A plaintext manifest exposes the product identity, execution base, image length, signing-key identifier and plaintext digest; the digest permits confirmation of a guessed image. Encrypting block 0 hides those manifest bytes in transit, but does not hide UF2 or transport headers. Package and AES-key identifiers, block count, image addresses and useful lengths remain visible, and image length can be inferred from them. The retained manifest is plaintext for boot verification.

The unchanged package identifier also permits correlation with other packages carrying the same signed manifest, including a copy distributed in plaintext. Manifest encryption does not provide traffic anonymity.

### 6.1 Identifiers

- **Product identifier:** vendor-chosen opaque 16-byte value, compared byte for byte with local policy.
- **Signing-key identifier:** first 16 bytes of SHA-256 over the provisioned P-256 public key in uncompressed form, `0x04 || X || Y`, 65 bytes, with 32-byte big-endian coordinates. It selects only among provisioned keys; a package-carried key is never trusted.
- **Encryption-key identifier (transport only):** opaque nonzero 16-byte label assigned during provisioning, not derived from the AES key. It MUST be unique among provisioned AES keys on a device. Devices sharing an AES key use the same label.
- **Package identifier:** [section 4](#4-package-association).

## 7. Cryptographic construction

### 7.1 Whole-image authorization

The manifest signs the plaintext digest and image authorization metadata, not transport encryption information. There is no separate digest of encrypted data and no whole-image GCM operation.

- **Plaintext digest** = SHA-256 of exactly L plaintext image bytes in image order.
- **Signed message** = `"SUF2-MANIFEST"` || `0x00` || manifest[0..191].
- **Signature** = ECDSA P-256 with SHA-256 over the signed message.
- **Package identifier** = first 16 bytes of SHA-256 of manifest[0..255].

Every value is computed over the exact serialized plaintext bytes, not ciphertext or a re-encoded copy.

Hash the signed message once with SHA-256. Implementations MUST NOT hash twice by passing a hash to a library call that expects a message. Store `r || s` as two 32-byte big-endian integers.

With n the P-256 group order (`0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551`), require 1 <= r <= n - 1 and 1 <= s <= (n - 1) / 2. Producers MUST replace a larger s with n - s; verifiers MUST reject out-of-range values. Low-S prevents signature malleability from changing the package identifier.

### 7.2 Independent block encryption

For encrypted block b = `blockNo` with useful length U:

- Generate a fresh 12-byte nonce for this encryption invocation.
- **AAD** = `"SUF2-BLOCK-AEAD"` || `0x00` || package identifier || `u32(transport flags)` || encryption-key identifier || `u32(numBlocks)` || `u32(b)` || `u32(targetAddr)` || `u32(U)`.
- For b = 0, encrypt the exact 256-byte signed manifest, including its signature, with `targetAddr = 0` and U = 256.
- For b > 0, derive k = b - 1 and encrypt exactly plaintext image[256 x k .. 256 x k + U - 1].
- Use AES-256-GCM, the provisioned AES key, this nonce and AAD to produce U ciphertext bytes and a 16-byte tag.
- Place nonce, tag and ciphertext at the offsets in [section 3](#3-uf2-transport-profile), then zero-pad the stored content.

The receiver MUST bound block numbering and apply the address, U and association checks available from clear headers under [sections 4](#4-package-association) and [5](#5-package-layout) before decryption. Checks requiring the signed manifest follow its authenticated decryption. It MUST use block number 0 for the manifest, not the underflowing image-chunk expression `blockNo - 1`. AAD binds the block role, index and listed transport claims; manifest processing confirms them against the signed image. The new domain prefix and block-number convention MUST NOT be replaced with the previous draft's chunk AAD. GCM authenticates the nonce through tag verification.

The receiver MUST verify the block's tag before writing its decrypted bytes to candidate storage, parsing a decrypted manifest, or exposing plaintext outside the bounded decryption buffer. Library output before tag verification is untrusted and MUST NOT be released.

A valid GCM tag does not replace signing authorization: a holder of the shared AES key can produce tags. Only the final comparison with the signed plaintext digest authorizes the complete image. Signed-only chunks likewise remain provisional until this final check; they have no individual data signature.

**Dedicated AES keys.** An AES key provisioned for SUF2 MUST be used only for SUF2 block encryption. This keeps nonce management and lifetime accounting within one defined boundary; cross-protocol coordination is not specified here.

**Nonce and invocation budget.** For every block encryption invocation, including manifest encryption, the producer MUST generate its nonce with a cryptographically secure random generator and MUST NOT accept user-supplied nonces. A nonce MUST NOT repeat under one AES key. Under NIST SP 800-38D, the total MUST NOT exceed 2^32 encryption invocations for one key over its lifetime, shared across all producers.

Count each encrypted block, including discarded encryptions and re-encryptions for retries. Copying or retransmitting already-created blocks consumes no additional invocation. Plaintext blocks consume none. Enforce the shared lifetime budget in the provisioning/signing pipeline, not independently per process, workstation or device. Per-block encryption choices do not remove this requirement.

For example, a 1 MiB image has 4,096 image chunks. Firmware-only encryption consumes 4,096 invocations; encrypting the manifest as well consumes 4,097. The budget allows at most 1,048,576 firmware-only packages or 1,048,320 fully encrypted packages per AES key if no invocations are discarded. Sending one of those packages to many devices consumes no further invocations.

### 7.3 Producer sequence

1. Start with a zeroed manifest and fill image metadata and the signing-key identifier.
2. Hash the complete plaintext image and write its digest.
3. Sign the manifest and normalize the signature to low-S.
4. Compute the package identifier.
5. Choose the encryption mode for each block. Common producer options are **none** (all blocks plaintext), **firmware only** (plaintext manifest, every image block encrypted), and **all blocks** (manifest and every image block encrypted). Selective mixtures MAY also be produced, subject to receiver policy.
6. Reserve sufficient shared key-lifetime budget before any encryption. Emit block 0 with the package identifier, `targetAddr = 0` and U = 256; encrypt its signed manifest if selected.
7. For each image chunk, set `targetAddr` to execution base + 256 x k using checked arithmetic. Carry the package identifier and that block's flags/key selection; encrypt independently if selected, otherwise zero the key identifier, nonce and tag and carry plaintext.
8. Write canonical block numbering, useful lengths and zero padding.

## 8. Receiver behavior

### 8.1 Sector classification and block processing

1. If any UF2 magic is wrong, ignore the sector.
2. If `familyID present` is clear or the family ID differs, ignore the block. It is not SUF2 input and MUST NOT start, change or fail a session.
3. For a recognized SUF2 block, apply the session-state rules in [section 8.2](#82-sessions) first. Once collection is closed, incoming blocks MUST NOT change the retained package, candidate or verification result.
4. With no session or while collecting, check the transport structure, local bounds and session association. A failure enters Failed and reports its cause.

A receiver MUST NOT fall back to accepting plain UF2 as authorized firmware.

**Buffering.** Before keeping a block in an untrusted package buffer, the receiver MUST check its transport layout, count, index, address arithmetic, useful length, padding, local buffer bounds and session association. It does not need to decrypt the block or have a verified manifest. Buffering MUST NOT modify an eligible application, the trusted loader, keys, policy or installed-manifest storage.

**Storing plaintext.** Before storing an image chunk's plaintext, the receiver MUST:

1. Check its transport fields, implied execution base, useful address range and derived image offset against local execution-address policy and fixed image and storage limits, using checked arithmetic. Buffered input is checked again when processed; having been received earlier does not make it trusted.
2. Apply the local encryption policy ([section 9.3](#93-encryption-policy)). For an encrypted chunk, select the provisioned AES key and verify and decrypt it as in [section 7.2](#72-independent-block-encryption). For a plaintext chunk, require a zero key identifier, nonce and tag.
3. Make sure the chosen destination is not boot-eligible while it is being modified ([section 8.3](#83-storage-and-recovery-choices)).
4. Write the useful plaintext bytes at the locally chosen candidate base plus 256 x k. For direct installation at the execution base, this is the validated `targetAddr`; for staging or an inactive slot, local policy supplies the mapping. Handle flash erase and program alignment without erasing or corrupting chunks already stored.

**Timing.** Image blocks MAY be processed before block 0 arrives, after manifest verification, or after full collection. Acceptance in any arrival order ([section 5](#5-package-layout)) does not require immediate processing.

**Manifest checks.** A receiver MAY defer manifest verification until [section 9.1](#91-candidate-verification-and-commit), but MUST complete it before copying a candidate as authorized firmware or committing eligibility. Earlier plaintext writes do not exempt it from any check.

Before parsing or retaining a processed manifest, apply the block's local encryption policy, authenticate and decrypt encrypted content under [section 7.2](#72-independent-block-encryption), and retain only the exact plaintext signed manifest in the provisional manifest buffer. A failed tag MUST NOT reach manifest parsing. A buffer-first receiver MAY retain the original encrypted block until processing, subject to the same checks.

### 8.2 Sessions

Use fixed local image/block/storage limits, checked arithmetic and completeness tracking for the manifest and every image chunk. `numBlocks` MUST be at least 2 and no greater than the local block limit; `blockNo` MUST be less than `numBlocks`. Retain enough bounded metadata to check earlier chunks during manifest processing.

The following are logical states, not required API or implementation names. Track receipt separately from processing: a buffered block can be received without its chunk having been decrypted or written.

| State | Event | Action |
| --- | --- | --- |
| No session | First SUF2 block fails an applicable check | Enter Failed without writing its candidate bytes |
| No session | First block passes transport checks | Start Collecting its package identifier and count; establish an AES-key identifier only if this block is encrypted; buffer or process the block |
| Collecting | New matching block | Buffer or process it; mark received only after successful retention; mark a chunk processed only after its checks and plaintext storage succeed |
| Collecting | Manifest is processed | Authenticate/decrypt if encrypted, then check its signature, policy and association, including previously received addresses and lengths |
| Collecting | Identical duplicate | Accept without rewriting flash or changing completeness |
| Collecting | Failed check, conflicting duplicate, different session fields, or storage failure | Enter Failed; never silently switch packages |
| Collecting | Manifest and all image blocks received | Close collection and enter Collected; the package is not yet authorized |
| Collected | Begin final processing | Enter Verifying; process buffered blocks and perform [section 9.1](#91-candidate-verification-and-commit) |
| Verifying | All required checks and durable commit succeed | Enter Committed |
| Collected / Verifying | Retained-input, cryptographic, policy, storage or commit failure | Enter Failed; do not authorize the candidate |
| Collected / Verifying / Committed | Identical incoming block | Ignore without changing retained input, candidate or completeness |
| Collected / Verifying / Committed | Any other incoming SUF2 block, including malformed input | Report and drop without changing state or interrupting local processing |
| Failed | Any incoming SUF2 block | Report and drop until local reset |

Duplicate identity covers the complete original 512-byte block, including nonce, tag and padding, not just its decrypted content.

A receiver MAY compare retained original blocks or use bounded conflict-detection metadata, such as a SHA-256 fingerprint per block. Discarding ciphertext does not remove this requirement.

Storage or read failures MUST be reported, not treated as duplicates. During collection or verification, these failures fail the session. After Committed, they MUST NOT mutate the committed image or bypass its boot checks.

For sizing examples, see [resource planning in the design guidelines](../implementers/design-guidelines.md#9-resource-planning).

Every transition to Failed MUST report its cause through documented status/error mechanisms. Preservation of the old application depends on [section 8.3](#83-storage-and-recovery-choices).

A local reset is disconnect, re-enumeration, reboot, timeout or a local command; no package field may trigger it. A close or timeout never proves completeness or authorizes boot.

**No resumed reception.** A reset discards reception completeness and any in-memory authorization result. A new receiving session MUST receive the manifest and every chunk again; old bytes need not be erased immediately, but MUST NOT count as received. Recovery of an installation from a complete stored candidate is a separate operation governed by [section 8.3](#83-storage-and-recovery-choices), not resumed reception.

### 8.3 Storage and recovery choices

Processing time and destination layout are separate choices. Any processing strategy in [section 1](#1-scope) can use the layouts below.

Local policy MAY permit direct writes at validated image addresses or map them to candidate storage. Unchecked package addresses MUST NOT select write destinations. **Storage mapping is not executable relocation:** it does not change the signed execution base. Before starting the application, the platform MUST make the verified image available at that base, by copying or a platform address mapping that preserves the checked bytes.

The platform MAY choose any storage strategy preserving the verification and boot rules:

- **Separate staging:** receive plaintext into staging, verify it, then copy to an application destination. Re-verify staging immediately before destructive copying and verify the destination before commit.
- **Inactive application slot:** receive directly into a non-bootable slot; verify it in place and commit after the complete image passes.
- **Destructive recovery:** receive directly into the application area being replaced. Before any destructive write, durably invalidate its boot eligibility or ensure trusted boot verification rejects every incomplete state. A failed, reset or interrupted transfer may lose the old application; independent trusted recovery MUST remain available.

No particular strategy, journal or preservation of the previous application is mandatory. The integration MUST document its chosen strategy, flash limits and failure behavior. Rejection before destructive writes MUST leave the installed application unchanged; after those writes, recovery rather than old-image preservation may be the guarantee.

Package metadata cannot select or weaken this policy. Retained eligibility records, manifests, journals and slot selection are platform state, not trusted merely because a transfer began.

**Installation recovery.** Once reception and candidate verification ([section 9.1](#91-candidate-verification-and-commit), steps 1-3) have completed, the platform MAY recover an interrupted copy or commit without retransmission. After reset, it MUST repeat the manifest, policy, signature and complete stored-image checks in [section 9.2](#92-boot-verification) on the candidate, validate recovery-state fields and preserve the verified source through copying. Recovery need not reconstruct transport blocks or reception completeness; final destination verification and durable commit still follow [section 9.1](#91-candidate-verification-and-commit), steps 4-5. A journal can locate work, but cannot authorize firmware. If no complete candidate can be re-authenticated, recovery requires a fresh transfer.

## 9. Final and boot verification

### 9.1 Candidate verification and commit

After the manifest and all image blocks have been received, the receiver MUST finish any deferred processing and verification:

1. Process a buffered manifest under [section 8.1](#81-sector-classification-and-block-processing), including policy and GCM verification before parsing if encrypted. Check or recheck the plaintext provisional manifest, package identifier, signature and local policy. Check that the block count and chunk lengths match the signed image length and every image address matches the signed execution base plus its chunk offset.
2. Process any buffered image blocks under [section 8.1](#81-sector-classification-and-block-processing).
3. Once every chunk is processed, freeze the candidate. Read exactly L plaintext bytes from candidate storage in image order, compute SHA-256 and compare with the signed hash.
4. If copying to another destination, re-verify the source immediately before destructive copying, preserve it through the copy and perform the same manifest, policy, signature and image-hash checks on the destination.
5. Durably store the exact plaintext signed manifest and its association with the verified destination, then commit boot eligibility as the final durable step.

**Commit invariant:** boot eligibility MUST NOT become durable until the corresponding verified image and exact signed manifest are durably stored and associated with that destination. This requirement applies across power loss; the platform chooses the record layout and commit mechanism.

The final destination MUST pass verification before commit, regardless of processing strategy. An arrival-order hash or a hash of an input buffer alone does not verify bytes subsequently written elsewhere.

Candidate bytes MUST remain unchanged between verification and commit/use. The receiver may retain or discard ciphertext after processing, provided the duplicate-detection rules remain satisfied.

On failure, do not commit, execute or export the candidate as authorized firmware. Failed encryption MUST NOT fall back to signed-only processing.

### 9.2 Boot verification

Retain the exact 256-byte signed manifest at a platform-defined location associated with the installed plaintext image. Before every application start:

1. Check manifest structure and reserved fields.
2. Check product identifier, execution base and image length against local boot policy.
3. Select the provisioned signing key and verify the signature, including low-S ranges.
4. Hash exactly L installed plaintext bytes in image order and compare with the signed digest.

If any check fails, do not start the application; enter trusted recovery. No ciphertext, transport flags, AES key identifier, AES key, nonce or GCM tag is required at boot. Encryption information is not retained in the signed manifest; encryption policy applies only to package reception.

Keep checked bytes unchanged until execution; see [trust-chain.md](../reference/trust-chain.md#2-requirements-for-a-verified-boot-claim).

### 9.3 Encryption policy

A producer can build signed-only, firmware-only encrypted, fully encrypted or selectively mixed packages from the same plaintext signed manifest. The producer chooses block encryption; the receiver independently decides whether those choices satisfy protected local policy. Typical receiver choices are:

- **Optional encryption:** accept any mixture of plaintext and encrypted blocks, including a plaintext image with an encrypted manifest. Every encrypted block must pass GCM verification; every image still requires signature and final-digest verification.
- **Firmware encryption required:** reject every plaintext image block before candidate writes, including blocks that arrive before the manifest. The manifest MAY be plaintext or encrypted.
- **All-block encryption required:** require encrypted content in block 0 and every image block. Reject a plaintext manifest before parsing it and plaintext image blocks before candidate writes.
- **Plaintext transport only:** accept signed-only packages and reject encrypted blocks, even if an AES key is provisioned. A device with no AES key also cannot accept encrypted blocks.

A receiver MAY reject policy-incompatible blocks before buffering. When policy is enforced during deferred processing instead, no incompatible plaintext may be released, parsed as a manifest or written to candidate storage. Track the required encryption coverage for the manifest and all image blocks; the presence of one encrypted block MUST NOT satisfy a policy requiring encryption of others.

This policy MUST be held in protected local configuration. Package fields and producer settings cannot select or relax it.

The signature authorizes the plaintext image, not how it was transported. Anyone holding plaintext and the signed manifest can repackage individual blocks or the complete package without encryption, so only the receiver's local policy can refuse that mode. Signing remains mandatory for every producer option; partial encryption does not make plaintext portions confidential.

## 10. Installation (informative)

For the required storage and recovery outcomes, see [section 8.3](#83-storage-and-recovery-choices). For practical flash-layout and resource choices, see [design-guidelines.md](../implementers/design-guidelines.md).

## 11. Releases and compatibility

The package has no independent numeric format-version field. The published SUF2 release identifies its exact wire contract, fixed algorithms, magic values and domain prefixes.

Before publication, release documentation MUST identify the matching producer and receiver implementations. After publication, an incompatible contract change MUST belong to a new release and define unambiguous on-wire discrimination, with matching domain separation where cryptographic constructions change.

This draft revision requires transport flags 2 or 3 in every block. Previous prototypes accept only 0 or 1 and reject the new values before candidate writes. Conversely, receivers implementing this revision MUST reject previous values 0 and 1. The manifest layout, signature domain and boot-verification construction are unchanged, but encrypted transport uses the new `SUF2-BLOCK-AEAD` domain and block number, including 0. Do not mix transport contracts within one package.

Future incompatible contracts MUST be distinguishable in every block before a receiver of this contract writes candidate plaintext. A different UF2 family ID is one way to do this: old receivers then ignore those blocks ([section 8.1](#81-sector-classification-and-block-processing)). Changing only the manifest magic is not enough, because image blocks may arrive first. A release name alone cannot distinguish incoming bytes.

A block carrying this contract's family ID but a layout or value this contract does not define is rejected, not ignored. Receivers MUST NOT infer a release, negotiate weaker checks or silently reinterpret incompatible layouts. Reserved bytes are not a substitute version or extension mechanism.

## 12. Explicit non-features

Anti-rollback or security counters, timestamps as authorization, extensible tags, compression, sparse or multi-component images, bootloader self-update, resuming an interrupted reception, public-key recipient wrapping, key distribution and encryption at rest.

## 13. Open items

This remains a design proposal, not a security-reviewed or hardware-validated format. Review the changed layout and block construction independently before freezing a release.

**Prototype support:** Python and .NET packers emit signed-only packages using the previous transport draft. Portable firmware still implements flags 0/1, one package-wide encryption mode, a plaintext manifest, and image-only `SUF2-CHUNK-AEAD` with chunk index k when keys and a supporting port are provisioned. It rejects revised flags 2/3 and cannot receive encrypted manifests.

The browser dashboard preserves previous flags 0 for **None**, and experimentally emits revised per-block flags 2/3 for **Firmware only** and **All blocks**, including encrypted manifests. It generates random nonces and rejects repeats within a package, but does not enforce shared lifetime accounting or guarantee uniqueness across packages and producers. This documented limitation does not relax section 7.2's requirements: the dashboard is not a fully conformant encrypted producer. A warning acknowledgement or local counter is not budget enforcement. See the [dashboard limits](../../host/direct/README.md#random-nonce-limitation).

Existing tests establish selected producer, transport and previous-receiver behaviors, not full conformance to this revision or hardware assurance.

This revision changes transport compatibility, not the retained signed-manifest layout or boot checks. Repackaging or migration requires matching revised producers and receivers; changing documentation does not upgrade an installed loader. Older manifest layouts from earlier prototype generations remain incompatible.

| Task | Notes |
| --- | --- |
| Per-block transport migration | Migrate CLI packers, portable receiver, crypto ports and integration checks; dashboard encrypted output is experimental and incompatible with current firmware |
| Encrypted producers | Enforce the shared AES-key lifetime invocation budget before enabling host encryption |
| Conformance coverage | Implement and report the remaining revised catalogue cases for each supported strategy |
| Register the family ID | Add 0x1E0424ED to the upstream UF2 list |
| Test vectors | Publish signed-only, firmware-only encrypted, fully encrypted and selectively mixed packages; include manifest GCM, intermediate values, reordered reception and buffer-first cases |
| Resource costs | Measure provisional-receive bounds, duplicate fingerprints, per-boot SHA-256, flash alignment and package overhead |
| Storage integrations | Demonstrate buffered and incremental processing with interruption tests for each chosen destination strategy |
| Release compatibility | Bind the first published contract to its release and matching implementations |

# SUF2 specification

SUF2 (Secured UF2) adds firmware authentication to a UF2-derived format. A package contains one signed manifest block and image blocks carrying 1 to 436 useful bytes each. A 256-byte image chunk is recommended for flash handling, not required by the format. Blocks may arrive in any order.

The manifest identifies the firmware and signs one to four region entries, each containing a start address, length and SHA-256 digest of its plaintext bytes. Gaps are not image bytes. Before every application start, the device verifies the manifest's ECDSA P-256 signature, checks local policy and compares every installed region with its signed digest. Receiving or writing bytes does not authorize them to run.

**This specification defines a format and the checks a device must make. It does not define a secure bootloader.** Each integrator chooses the processing, storage and encryption policy that fits the product. The bootloader and platform enforce the checks and protect the trust chain.

> **Draft:** this contract is not frozen. The signed region table, variable-length manifest and transport flags 4/5 are design requirements only; no current packer or receiver implements them. The dashboard experimentally emits an earlier per-block encryption draft and does not enforce the shared AES-key lifetime budget. Prototype compatibility and remaining design work are listed in [section 13](#13-open-items).

```mermaid
flowchart TB
    subgraph file["SUF2 file: N + 1 blocks of 512 bytes, any arrival order"]
        direction LR
        b0["Block 0: signed manifest"] ~~~ bx["Image blocks ..."] ~~~ bn["Block N: last chunk"]
    end
    subgraph block["Every SUF2 block"]
        direction LR
        h["UF2-derived header: 32 bytes"] ~~~ p["Transport header: 40 bytes"] ~~~ c["Manifest or image: U bytes"] ~~~ r["Zero padding: 436 - U bytes"] ~~~ e["End magic: 4 bytes"]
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
- `u64` is an unsigned 8-byte little-endian integer.
- `bytes[n]` is a string of n bytes, stored and hashed in the order shown. Magic byte sequences, encoded names, nonces, digests and tags are byte strings; signing and encryption key IDs use `u32`. The signature holds two big-endian integers ([section 7](#7-cryptographic-construction)).
- `x[a..b]` means bytes a to b of `x`, inclusive; `||` means concatenation. Quoted strings represent ASCII bytes without a terminator.
- Reserved fields and flag bits MUST be zero and MUST be rejected if nonzero.
- A receiver MUST reject values not defined by this contract. There is no metadata extension or algorithm-selection mechanism.
- **Ignore:** discard input without an error or session change. This applies to unrelated sectors and identical duplicates after collection closes.
- **Reject:** an applicable format, association, policy, cryptographic or storage check fails; report the cause and fail the uncommitted session.
- **Drop and report:** discard incoming SUF2 input without changing a closed or failed session. [Section 8.2](#82-sessions) determines which action applies.

Terms:

- **Plaintext image:** the complete set of included bytes at their intended addresses, authorized together by one signed manifest. It need not occupy one continuous address range.
- **Region:** a maximal nonempty run of adjacent included image bytes. A gap separates regions.
- **Region table:** the signed address-ordered list of R entries `(S_j, L_j, D_j)`, for j = 0 ... R - 1: start, nonzero length and plaintext SHA-256 digest.
- **Image map:** the reception-time address-ordered sequence of chosen chunk addresses and useful lengths, `(A_i, U_i)`, for image blocks i = 1 ... N. It must cover the signed regions exactly, but its chunk boundaries are not signed or needed for final-address boot verification.
- **Manifest length M:** exactly `112 + 40 x R` useful bytes, from 152 to 272, carried entirely in block 0.
- **Included length L:** the sum of all signed region lengths. It is derived, not a separate manifest field. Likewise B is the first region's start and N is the transport image-chunk count, not a signed manifest field.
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

## 3. UF2-derived transport profile

SUF2 uses the same outer block layout as the [upstream UF2 specification](https://github.com/microsoft/uf2#file-format): a 512-byte block containing a 32-byte header, a 476-byte data area and a final magic number. All fields except `data` are unsigned 32-bit little-endian integers. The UF2 field names, offsets and sizes are unchanged, but `magicStart0` MUST be `0x32465553`, stored as the four ASCII bytes `SUF2` (53 55 46 32), without a newline. The second and final magic values remain those of UF2.

This is UF2-derived framing, not a standard UF2 file. Standard UF2 parsers and loaders do not recognize the custom first magic. Magic values identify the format; they do not authenticate firmware.

The table follows UF2's Offset / Size / Value format. Field requirements are described below. Offsets are measured from the start of the complete block; sizes are in bytes.

| Offset | Size | Value |
| --- | --- | --- |
| 0 | 4 | `magicStart0`: first magic number, `0x32465553` (`SUF2`) |
| 4 | 4 | `magicStart1`: second magic number, `0x9E5D5157` |
| 8 | 4 | `flags`: block flags |
| 12 | 4 | `targetAddr`: 0 for block 0; A_i, the intended address of image chunk i |
| 16 | 4 | `payloadSize`: number of payload bytes used in `data`, at most 476 |
| 20 | 4 | `blockNo`: sequential block number; 0 for the manifest, i for canonical image chunk i = 1 ... N |
| 24 | 4 | `numBlocks`: total number of blocks in the file, N + 1, where N is the transport image-chunk count |
| 28 | 4 | `familyID`: target MCU family identifier, as in UF2 |
| 32 | 476 | `data`: payload area, with unused bytes zero-padded |
| 508 | 4 | `magicEnd`: final magic number, `0x0AB16F30` |

All three magic values identify the block as SUF2. A receiver collects it only when its `familyID present` flag is set and its family ID matches the target's protected local configuration.

### Flags

Producers MUST set the outer header's `flags` to `0x00002001`, consisting only of:

- `0x00000001` - **not main flash:** the block's payload is not raw firmware to write directly to main flash.
- `0x00002000` - **familyID present:** the header field at offset 28 contains the family identifier.

No other outer header flag bits are permitted in recognized SUF2 input. Classification and rejection follow [section 8.1](#81-sector-classification-and-block-processing). These flags are separate from the payload's transport flags, which select plaintext or encrypted content.

The `not main flash` flag remains set as an additional safeguard for tools that interpret the inherited flags. It does not restore standard UF2 recognition or provide authentication.

### Family ID

Producers MUST set `familyID` to the target MCU family identifier used for ordinary UF2 on that platform. SUF2 does not reserve a format-specific family ID: the first magic word identifies SUF2. The same target family ID MUST appear in every block of a package.

A receiver MUST compare the field against its protected local target-family configuration and ignore blocks for other families or without the `familyID present` flag, as specified in [section 8.1](#81-sector-classification-and-block-processing). Family matching is transport filtering, not product authorization. The signed product name and local address policy remain mandatory.

### Payload size

The SUF2 transport header occupies 40 bytes of the 476-byte `data` area, leaving at most 436 useful content bytes. Producers SHOULD use 256-byte image chunks when practical for the target's flash handling; their normal declared payload is 296 bytes. The format does not require that chunk size.

`payloadSize` MUST be a multiple of 4, as in UF2, and MUST satisfy `40 + U <= payloadSize <= 476`. Producers MAY include zero padding in the declared payload. The smallest permitted declaration is `4 x ceil((40 + U) / 4)`. Receivers MUST validate U before this calculation and reject an invalid declaration before retaining or processing recognized SUF2 blocks. Both U and `payloadSize` MAY differ between image blocks in one package.

Image blocks MUST have `1 <= U <= 436`. Block 0 carries the complete manifest and MUST have U = M, one of 152, 192, 232 or 272 bytes across this profile. A given receiver MUST require its preconfigured fixed M_expected before buffering or decryption, then require the parsed region count to equal R_expected under section 6. A short image chunk MAY retain a 296-byte declaration with padding, or use a smaller permitted declaration. For example, image U = 1 permits `payloadSize = 44`, U = 256 normally uses 296, and U = 436 requires 476. Minimal manifest declarations are 192, 232, 272 and 312 respectively.

The complete transport block remains 512 bytes. Every `data` byte after the U stored content bytes MUST be zero, whether included in the declared payload or outside it. Padding does not enlarge U or introduce additional metadata.

### SUF2 payload

The authentication/encryption envelope is entirely inside the inherited UF2 `data` field; it is not an additional outer transport header. A SUF2-aware receiver is required to extract useful plaintext rather than write the envelope as raw firmware. For image blocks, `targetAddr` identifies that plaintext's intended address; block 0 uses the manifest-specific value above.

The SUF2 data-area layout is below. Offsets are relative to the start of UF2 `data`, which begins at byte 32 of the complete block; sizes are in bytes. Content starts at offset 40 and occupies exactly U bytes. The remaining `436 - U` bytes are zero padding. There is no package identifier or replacement fixed identifier in this header.

| Offset | Size | Value |
| --- | --- | --- |
| 0 | 4 | Useful content length, U (`u32`); normally 256 |
| 4 | 4 | Transport flags (`u32`): 4 for plaintext content, 5 for encrypted content |
| 8 | 4 | Encryption-key identifier (`u32`); unused zero placeholder for plaintext content |
| 12 | 12 | Per-block nonce; zero for plaintext content |
| 24 | 16 | Per-block GCM tag; zero for plaintext content |
| 40 | U | Manifest or stored image chunk |
| 40 + U | 436 - U | Zero padding; all bytes MUST be zero |

Receivers MUST reject nonzero padding before processing content, including bytes outside the declared `payloadSize`. Padding is excluded from image hashes and GCM input. A block with U = 436 has no data-area padding.

Block 0 carries the complete signed manifest, with U = M, either as plaintext or as M ciphertext bytes. Its encryption choice is independent of every image block. If encrypted, the receiver MUST authenticate and decrypt it before parsing the manifest or checking its signature. Multi-block manifests are not part of this profile.

**Where block 0 is stored is a bootloader choice.** Local policy selects its fixed-size reception buffer and retained manifest location; package addresses do not. The received manifest MUST remain separate from the installed manifest until verified commit. Boot verification retains the exact M-byte signed manifest, which includes its region table, not transport blocks or transport chunk boundaries. Any platform record carrying M must match protected M_expected, and the signed region count must match R_expected.

Producers MUST set `targetAddr` to zero in block 0; receivers MUST reject a nonzero manifest address under the session rules in [section 8.2](#82-sessions). Zero is not an instruction to write the manifest at address zero.

**Image blocks carry their intended addresses, as in UF2.** Producers MUST use the addresses in [section 5](#5-package-layout), whether chunks are encrypted or not. `targetAddr` identifies the first useful plaintext byte, not the transport header or ciphertext storage. Receivers MUST validate it under [sections 4](#4-package-association) and [5](#5-package-layout) before using the storage mapping in [section 8.3](#83-storage-and-recovery-choices).

### Transport flags

Transport flags MUST be exactly 4 or 5. Bit 2 is the mandatory discriminator for the current draft; bit 0 selects encryption of this block's content, and bit 1 MUST be zero. This is a fixed contract, not an optional extension or negotiation mechanism. Values 0/1 and 2/3 belong to earlier contiguous-image drafts and MUST be rejected before content processing; all other values MUST also be rejected.

Plaintext blocks (flags 4) MUST have a zero encryption-key identifier, nonce and tag. The key identifier is an unused canonical placeholder: receivers MUST NOT look up an AES key for plaintext blocks. Encrypted blocks (flags 5), including an encrypted manifest, MUST select a provisioned AES-key identifier and carry their own nonce and GCM tag. Every u32 key ID, including zero, is valid for encrypted content when provisioned. All encrypted blocks in one package MUST select the same AES-key identifier; plaintext blocks still carry zero. Transport flags, not the key identifier, determine whether content is encrypted. None of these encryption fields is signed.

## 4. Package association

SUF2 carries no unique package identifier. A receiver collects one update per session, including blocks received before the manifest. A producer MUST NOT interleave different updates in that session; starting another update requires a local reset under [section 8.2](#82-sessions).

The receiver MUST require the same target `familyID` and `numBlocks` in every collected block. Transport flags MAY differ between blocks. The first encrypted block establishes the session's AES-key identifier, which MAY be zero; every subsequent encrypted block MUST use that identifier. Plaintext blocks carry a zero key identifier and neither establish nor change the session's AES-key selection. The receiver MUST track whether an AES-key selection has been established separately from its numeric value; zero MUST NOT mean an unset selection.

When it processes block 0, the receiver MUST first authenticate and decrypt its content if encrypted, then validate its structure and retain the exact plaintext signed manifest. It MUST verify the manifest, reconcile its length with R, and require all N image chunks to cover the signed region table exactly before authorization. N is a bounded transport claim, not signed metadata. Verification may be deferred under [section 8.1](#81-sector-classification-and-block-processing). Two different plaintext signed manifests in one session MUST fail collection.

Magic values, family matching, counts and valid GCM tags do not identify one exact signed image. Blocks from different updates can pass those checks when their fields match, including under a shared AES key. Conflicting duplicates or counts fail collection immediately; otherwise, data outside or missing from the signed regions MUST fail exact-coverage checks, and substituted region bytes MUST fail their signed digests. Earlier writes remain provisional and may already have affected a destructive-recovery candidate. The lack of early package identification does not relax final verification, commit or boot requirements.

Image addresses do not imply a common base by subtracting a chunk offset. The receiver MUST build and validate the reception image map from `targetAddr` and U under section 5, including blocks received before the manifest. The signature authenticates region addresses, lengths and digests; exact chunk coverage and final plaintext hashing bind the received image to that table. The manifest signature alone or a valid GCM tag does not prove that every required image byte was received or stored correctly.

Until the manifest has been checked, these values are only claims. They allow bounded provisional writes at locally chosen offsets, nothing more.

## 5. Package layout

An image contains L included bytes in one to four regions. Producers MUST retain every included byte at its intended address and reject overlaps, even identical ones. They MUST NOT silently rebase addresses, discard regions or fill gaps. An explicitly selected fill operation creates real included image bytes; it is not sparse transport. More than four maximal regions MUST be reported and rejected, not silently reduced by filling gaps or dropping bytes.

Producers MUST merge adjacent included bytes into maximal regions, sort regions by increasing address, and divide each region into contiguous chunks of 1 to 436 bytes. Chunks MUST NOT span gaps. Producers SHOULD choose 256-byte chunks where practical for flash handling, but MAY use other lengths, including mixed lengths within one region.

The canonical sequence orders the chosen chunks by address; it does not impose a fixed chunking grid. N is the actual chosen image-chunk count, not a value inferred from L or a signed field. With the recommended 256-byte splitting policy, N is the sum of `ceil(region length / 256)`; other policies can produce different counts and boundaries. Both L and N MUST be nonzero. Re-splitting an unchanged region does not change its digest or signing authorization.

The package contains one manifest block and N image blocks:

| blockNo | targetAddr | Canonical content | Useful bytes |
| --- | --- | --- | --- |
| 0 | 0 | Not image data | M-byte manifest, from 152 to 272 |
| i, for i = 1 ... N | A_i | Plaintext chunk P_i | U_i, from 1 to 436 |

In every block, `numBlocks` MUST equal N + 1, without arithmetic overflow. In canonical block-number order:

- Every U_i MUST be from 1 to 436.
- A_1 MUST equal S_0, the first signed region's start.
- For each consecutive pair, A_(i+1) MUST be at least A_i + U_i. Smaller values are overlapping or out of order and MUST be rejected.
- If A_(i+1) equals A_i + U_i, the chunks are adjacent and MAY have different lengths. A chunk shorter than 256 bytes MAY be followed immediately by another chunk.
- If A_(i+1) is greater than A_i + U_i, the gap is permitted, including after a short non-final chunk. Its bytes are absent from the package and digest.
- Every chunk MUST lie entirely within one signed region. Chunks MUST NOT span a gap, omit signed bytes or carry bytes outside the signed regions.
- Within each region, the first chunk MUST start at S_j, consecutive chunks MUST meet without gaps or overlaps, and the last chunk MUST end exactly at S_j + L_j. The sum of all U_i MUST equal the derived included length L.
- All indices 1 ... N MUST be received and processed. Exact region coverage and the session's completeness checks are both required; a valid digest over pre-existing bytes cannot substitute for missing reception.

All content after U MUST be zero. Padding is excluded from region digests and GCM input and MUST be checked before processing a block. Any ordering, overlap or canonicality conflict observable in retained descriptors MUST be rejected; checks requiring missing descriptors or the manifest MUST finish before authorization.

Address calculations MUST NOT wrap: each A_i MUST fit u32, and the last useful byte of each chunk (A_i + U_i - 1) MUST be no greater than `0xFFFFFFFF`. N + 1 MUST fit the outer transport count. Use checked or wider arithmetic for exclusive ends, sums and counts; do not truncate overflowing values. The numerical span between the lowest and highest region is not the image length or required storage size.

Before the manifest is verified, the receiver can still bound writes using the transport fields:

- **Claimed count:** N = numBlocks - 1, bounded by the fixed local chunk and metadata limits.
- **Minimum included length:** N bytes, since every image chunk is nonempty. N MUST fit the local included-byte limit before any image write. Actual L MUST satisfy N <= L <= 436 x N, using wider arithmetic.
- **Received lengths:** maintain a checked sum of unique image U values, excluding duplicates; it MUST fit local limits and eventually equal the sum of signed region lengths. A matching total alone does not prove exact per-region coverage.
- **Each chunk:** its useful address range and local candidate mapping MUST fit local limits before it is written.
- **Target address:** each useful range MUST satisfy protected local address policy before plaintext writes, even if the manifest has not arrived. No address-span-sized allocation or gap write may be inferred from sparse headers. These checks are provisional; signed region policy, exact coverage and every region digest must pass before authorization.

A receiver MAY impose a protected local image-chunk capacity C, from 1 to 436 bytes. It MUST document that limit and reject U_i greater than C before decryption or plaintext storage. C limits image chunks, not manifest bytes. Size the fixed manifest buffer from M_expected; encrypted-manifest processing needs a plaintext buffer covering max(C, M_expected). A four-region bootloader needs M_expected = 272. Storage and decryption buffers must cover their supported block roles.

For a region of 257 bytes at `0x08000000` and another of 12 bytes at `0x1FFF0000`, R = 2 and M = 192. This example targets a bootloader preconfigured with R_expected = 2 and M_expected = 192. Recommended 256-byte splitting gives L = 269 and N = 3. The package has four blocks (2,048 bytes), without filling the gap. A receiver with local capacity C = 256 and 256-byte staging slots at `0x20000000` could map them as follows:

| Block | Useful content | targetAddr | Example staging address |
| --- | --- | --- | --- |
| 0 | 192-byte manifest | `0` | Bootloader-selected manifest buffer |
| 1 | 256 image bytes | `0x08000000` | `0x20000000` |
| 2 | 1 image byte | `0x08000100` | `0x20000100` |
| 3 | 12 image bytes | `0x1FFF0000` | `0x20000200` |

With image `payloadSize = 296`, block 2 has 255 padding bytes inside the declared payload and 180 outside it; block 3 has 244 inside and 180 outside. Block 1 has 180 padding bytes outside the declared payload. The manifest's minimal declaration is 232, with 244 zero padding bytes outside it. Encryption changes neither useful lengths nor addresses. These staging slots need 768 bytes despite L = 269; their unused tails are not image bytes. The three chunk descriptors are needed for reception/staging checks, not boot verification at final addresses. The two signed region entries are retained within the manifest. Staging addresses are examples, not package fields.

A producer could instead choose one 257-byte chunk for the first region and one 12-byte chunk for the second: N = 2 and the package is 1,536 bytes. This needs a receiver supporting U = 257 and a suitable storage mapping, not the 256-byte slots above. The addressed image bytes, region table and signed manifest may remain unchanged. Rebuild transport numbering/counts and, if encrypted, re-encrypt affected blocks with fresh nonces under the changed AAD, counting those invocations.

A package is 512 x (N + 1) bytes, about twice the included-byte size for large regions using mostly full 256-byte chunks. Many short chunks increase that ratio; larger chunks reduce it and gaps themselves consume no blocks. The 256-byte recommendation fits common flash programming pages, not every device. Each platform still has to handle its own erase and program alignment without corrupting gaps or other included regions.

This overhead is accepted in favor of simplicity for the primary USB-update use case; see [the format rationale](../why-suf2.md#why-use-uf2).

Producers SHOULD emit blocks in ascending order. Receivers MUST accept any order, including the highest-numbered block first. Neither USB delivery nor filesystem write order establishes image order.

## 6. Manifest

The manifest contains a 48-byte header, exactly R region entries of 40 bytes each, and one 64-byte signature. Require `1 <= R <= 4` and `M = 112 + 40 x R`: 152, 192, 232 or 272 bytes. It fits entirely in one transport block; it is not padded to 256 bytes. Unused region entries are omitted, not serialized. Transport padding follows the M useful bytes and is not manifest data.

**Fixed size for a given bootloader.** The bootloader MUST already know its expected region count R_expected, from build-time or trusted provisioning configuration protected as local policy. This is its supported image's region/section count, not the number of flash sectors or transport chunks. Its manifest size is therefore fixed: `M_expected = 112 + 40 x R_expected`. For example, a two-region bootloader expects exactly 192 manifest bytes. Validate local R_expected in 1 ... 4 before use; do not derive buffer sizes or change expectations from incoming metadata.

Producers MUST target that configured count. Receivers MUST require block 0 U = M_expected and, after authenticated decryption if encrypted, R = R_expected before using table or signature offsets. Packages cannot change this local expectation. Although different bootloaders may use different counts, one bootloader does not learn or negotiate its count from a package.

Offsets are relative to the start of the plaintext manifest, carried as plaintext or ciphertext at UF2 data[40..40 + M - 1] in block 0; sizes are in bytes.

| Offset | Size | Value |
| --- | --- | --- |
| 0 | 4 | Manifest magic, ASCII `SUF2` (53 55 46 32) |
| 4 | 12 | Product name; fixed-width printable ASCII, zero-padded when shorter |
| 16 | 4 | Signing-key identifier (`u32`) |
| 20 | 4 | Region count, R (`u32`), from 1 to 4 |
| 24 | 8 | Creation timestamp (`u64`), UTC Unix seconds; zero means unknown |
| 32 | 16 | Creator name; null-terminated printable ASCII, zero-padded; informational only |
| 48 | 40 x R | Signed region table, in increasing address order |
| 48 + 40 x R | 64 | ECDSA signature, r followed by s |

Each region entry j = 0 ... R - 1 has the following layout, with offsets relative to that entry:

| Offset | Size | Value |
| --- | --- | --- |
| 0 | 4 | Region start address, S_j (`u32`) |
| 4 | 4 | Region plaintext length, L_j (`u32`), nonzero |
| 8 | 32 | SHA-256 digest, D_j, of exactly L_j plaintext bytes |

Rules:

- Reject R outside 1 ... 4, R not equal to R_expected, M not equal to M_expected or any M not equal to `112 + 40 x R` before using table or signature offsets.
- Region starts and lengths MUST fit u32, and each last included address `S_j + L_j - 1` MUST fit u32. Use wider arithmetic for exclusive ends and sums.
- Entries MUST describe maximal nonempty regions in increasing address order. Require `S_(j+1) > S_j + L_j`: overlapping, out-of-order or adjacent entries MUST be rejected. Producers merge adjacent source bytes before constructing entries.
- B and L are derived from the region table, not duplicated in the manifest. Neither B nor any region start is an entry point or staging base. The table does not authorize gap bytes.
- Require `R <= N <= L <= 436 x N`, using wider arithmetic, and exact coverage under section 5. N is not signed and may change with valid transport re-chunking.
- Validate both name encodings under [section 6.1](#61-identifiers). Check the product name, derived included length, chunk limits and every signed region against protected local policy. The platform selects and validates its application entry mechanism separately.
- A bootloader that knows its section layout MAY impose additional protected expected starts and permitted lengths or exact sizes for each region. Enforce those configured constraints when present. A fixed count/manifest size does not replace mandatory range/arithmetic checks, signature verification, exact reception coverage or every region's plaintext digest; all must still pass before authorization and on boot as applicable.
- There are no reserved manifest bytes in this layout. Do not append unused entries, arbitrary metadata or padding before the signature.

A plaintext manifest exposes the product and creator names, creation timestamp, signing-key identifier, region addresses/lengths and digests; those digests permit confirmation of guessed region contents. Encrypting block 0 hides those bytes in transit, but does not hide UF2 or transport headers. Target family and AES-key identifiers, block count, all chunk addresses and useful lengths remain visible. Regions and included length can be reconstructed from complete image transport. The retained manifest, including its region table, is plaintext for boot verification.

Clear family/key labels, addresses and counts can still permit traffic correlation. Manifest encryption does not provide traffic anonymity.

### 6.1 Identifiers

- **Product name:** vendor-assigned fixed-width 12-byte printable ASCII field.
  - It carries 0 to 12 printable ASCII bytes (`0x20` to `0x7E`). Shorter names MUST be zero-padded; after the first null, every remaining byte MUST be zero. A full 12-character name has no null terminator and is valid.
  - The empty name is permitted and encoded as 12 zero bytes. It MUST pass the same protected local name policy as any other name; it is not a wildcard or a default authorization path.
  - Producers MUST reject text inputs longer than 12 characters or containing a null byte, control character or non-ASCII character. They MUST NOT silently truncate, trim or change case.
  - Receivers MUST inspect at most 12 bytes, validate canonical encoding and compare the full field byte for byte, case-sensitively, against protected locally accepted names. Do not use unbounded C-string operations. Spaces are significant.
  - The name is a stable product code, not a changeable marketing label. For example, `SENSOR-A` is encoded as eight ASCII bytes followed by four zero bytes. The encoded name is signed; it is not a digest.
- **Signing-key identifier:** provisioning-assigned `u32` from 1 to `0xFFFFFFFF`, selecting a provisioned P-256 public key. Zero is invalid because authentication is mandatory. It is not derived from a hash of the key, and a package-carried key is never trusted.
- **Encryption-key identifier (transport only):** provisioning-assigned `u32` from 0 to `0xFFFFFFFF`, selecting a provisioned AES-256 key on encrypted blocks. Zero is a valid key ID, not a plaintext discriminator. Plaintext blocks use zero only as an unused placeholder and MUST NOT select an AES key. Devices sharing an AES key use the same identifier.

Both key identifiers are unsigned 32-bit little-endian integers, not key material. Producer and provisioning inputs MUST be validated before encoding, without truncation or wraparound. Provisioning MUST establish protected identifier-to-key mappings, and producers must use the matching assigned identifiers. IDs MUST be unique within each device's signing-key set and within its AES-key set; those are separate namespaces, so the same numeric ID MAY appear once in each. Duplicate IDs within a namespace MUST be rejected as ambiguous configuration. Unknown IDs MUST be rejected without fallback to a default key or an unsigned path.

Devices receiving the same signed package must map its signing-key ID to the authorized public key. Changing that ID changes signed manifest bytes and requires a new signature. Changing an AES-key ID requires re-encrypting affected blocks under the new AAD with fresh nonces and counting those invocations. Reassigning IDs does not reset the nonce history or shared invocation budget of the actual AES key.

### 6.2 Informational creation metadata

The creation timestamp is unsigned 64-bit little-endian Unix time: seconds since `1970-01-01T00:00:00Z`, with zero indicating unknown or omitted time. It is producer-supplied information, not trusted device time, an anti-rollback counter or proof of freshness.

The creator name is a 16-byte null-terminated printable ASCII string. It permits 0 to 15 characters before a required null terminator, with all bytes after the first null zero. Empty is 16 zero bytes. Producers MUST reject overlong text, embedded nulls, control characters and non-ASCII characters, without truncation, trimming or case changes. Receivers MUST validate it within the 16-byte field.

Both fields are signed for integrity, but MUST NOT select keys, change policy, authorize a person or bypass image checks. A creator string is an informational label, not authenticated user identity. Neither field proves when or by whom the image was actually built. In plaintext manifests these values are public; avoid unnecessary personal information. Zero/empty values need no default-identity fallback.

## 7. Cryptographic construction

### 7.1 Whole-image authorization

The signature authorizes every region start, length and plaintext digest, plus the manifest metadata. Transport encryption fields and chosen chunk boundaries are not signed. There is no separate digest of encrypted data and no whole-image GCM operation.

- **Region digest D_j** = SHA-256 of exactly the L_j plaintext bytes in region j, in increasing address order starting at S_j.
- **Signed message** = `"SUF2-REGION-MANIFEST"` || `0x00` || manifest[0..M - 65].
- **Signature** = ECDSA P-256 with SHA-256 over the signed message.

Region digests contain raw plaintext only: no domain prefix, address/length descriptor, transport header, nonce, tag, padding or gap bytes. The signed table separately binds each digest to its start and length. Do not substitute one digest of concatenated regions or the earlier `SUF2-MAPPED-IMAGE` descriptor stream.

The signed message covers the exact serialized header and all R entries, excluding only the final 64-byte signature. Its length is `69 + 40 x R`: 109, 149, 189 or 229 bytes. It is not a re-encoded manifest or a signature over only the region digests.

Re-splitting identical signed regions into different valid transport chunks may change N but does not change region digests or the signed manifest. Receivers MUST still prove exact received coverage before authorization. Changing a region address, length, digest or creation metadata changes signed bytes and requires a new signature.

Before hashing, validate the signed region table, all local bounds and any candidate-storage mapping. Stream each region's actual stored bytes through its own SHA-256 state, reading exactly its signed length. Any modified included byte must fail its region digest. At final addresses, no retained transport chunk map is needed to repeat these checks.

Hash the signed message once with SHA-256. Implementations MUST NOT hash twice by passing a hash to a library call that expects a message. Store `r || s` as two 32-byte big-endian integers.

With n the P-256 group order (`0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551`), require 1 <= r <= n - 1 and 1 <= s <= (n - 1) / 2. Producers MUST replace a larger s with n - s; verifiers MUST reject out-of-range values. Low-S rejects the alternate high-S form of a valid signature.

### 7.2 Independent block encryption

For encrypted block b = `blockNo` with useful length U:

- Generate a fresh 12-byte nonce for this encryption invocation.
- **AAD** = `"SUF2-REGION-BLOCK-AEAD"` || `0x00` || `u32(familyID)` || `u32(transport flags)` || `u32(encryption-key identifier)` || `u32(numBlocks)` || `u32(b)` || `u32(targetAddr)` || `u32(U)`.
- For b = 0, encrypt the exact M-byte signed manifest, including its signature, with `targetAddr = 0` and U = M.
- For b = i > 0, encrypt exactly P_i, the U_i included plaintext bytes at A_i. Do not encrypt address gaps or candidate-slot padding.
- Use AES-256-GCM, the provisioned AES key, this nonce and AAD to produce U ciphertext bytes and a 16-byte tag.
- Place nonce, tag and ciphertext at the offsets in [section 3](#3-uf2-derived-transport-profile), then zero-pad the stored content.

AAD is exactly 51 bytes: the domain and its zero terminator followed by seven little-endian u32 fields.

The receiver MUST bound block numbering and apply the address, U and association checks available from clear headers under [sections 4](#4-package-association) and [5](#5-package-layout) before decryption. Checks requiring the signed manifest follow its authenticated decryption. It MUST use the actual block number, including 0 for the manifest. AAD binds the target family, block role, index and listed transport claims, not one unique manifest; exact coverage and final region verification bind the image to the signed table. Earlier `SUF2-CHUNK-AEAD`, `SUF2-BLOCK-AEAD` and `SUF2-MAPPED-BLOCK-AEAD` domains MUST NOT replace this region-profile domain. GCM authenticates the nonce through tag verification.

The receiver MUST verify the block's tag before writing its decrypted bytes to candidate storage, parsing a decrypted manifest, or exposing plaintext outside the bounded decryption buffer. Library output before tag verification is untrusted and MUST NOT be released.

A valid GCM tag does not replace signing authorization: a holder of the shared AES key can produce tags. Only verified manifest authorization, exact coverage and all signed region digest comparisons authorize the complete image. Signed-only chunks likewise remain provisional until these final checks; they have no individual data signature.

**Dedicated AES keys.** An AES key provisioned for SUF2 MUST be used only for SUF2 block encryption. This keeps nonce management and lifetime accounting within one defined boundary; cross-protocol coordination is not specified here.

**Nonce and invocation budget.** For every block encryption invocation, including manifest encryption, the producer MUST generate its nonce with a cryptographically secure random generator and MUST NOT accept user-supplied nonces. A nonce MUST NOT repeat under one AES key. Under NIST SP 800-38D, the total MUST NOT exceed 2^32 encryption invocations for one key over its lifetime, shared across all producers.

Count each encrypted block, including discarded encryptions and re-encryptions for retries. Copying or retransmitting already-created blocks consumes no additional invocation. Plaintext blocks consume none. Enforce the shared lifetime budget in the provisioning/signing pipeline, not independently per process, workstation or device. Per-block encryption choices do not remove this requirement.

For example, a contiguous 1 MiB image using 256-byte chunks has 4,096 image chunks. Firmware-only encryption consumes 4,096 invocations; encrypting the manifest as well consumes 4,097. The budget allows at most 1,048,576 firmware-only packages or 1,048,320 fully encrypted packages per AES key if no invocations are discarded. Other chunking policies use their actual N. Sending one of those packages to many devices consumes no further invocations.

### 7.3 Producer sequence

1. Preserve included addresses and bytes, reject overlaps, merge adjacent included bytes and reject more than four maximal regions. Choose valid transport chunks. Start with an exact M-byte zeroed manifest and write R, the four-byte magic, canonical product and creator names, creation timestamp and signing-key identifier.
2. Write each region start and length, hash its exact plaintext under section 7.1 and write its digest. Omit unused entries.
3. Sign the manifest and normalize the signature to low-S.
4. Choose the encryption mode for each block. Common producer options are **none** (all blocks plaintext), **firmware only** (plaintext manifest, every image block encrypted), and **all blocks** (manifest and every image block encrypted). Selective mixtures MAY also be produced, subject to receiver policy.
5. Reserve sufficient shared key-lifetime budget before any encryption. Emit block 0 with the target MCU family ID, `targetAddr = 0` and U = M; encrypt its signed manifest if selected.
6. For each canonical image chunk i, set `targetAddr` to A_i and U to U_i. Carry the same target family ID and that block's flags/key selection; encrypt independently if selected, otherwise zero the key identifier, nonce and tag and carry plaintext.
7. Write canonical block numbering, useful lengths, declared payload sizes and zero padding. Do not interleave different updates in one receiver session.

## 8. Receiver behavior

### 8.1 Sector classification and block processing

1. If any outer block magic differs from [section 3](#3-uf2-derived-transport-profile), ignore the sector. This includes standard UF2's first magic, `0x0A324655`, even when the block carries the expected target MCU family ID.
2. If `familyID present` is clear or the family ID differs from the protected local target family ID, ignore the block. It is not input for this target and MUST NOT start, change or fail a session.
3. For a recognized SUF2 block, apply the session-state rules in [section 8.2](#82-sessions) first. Once collection is closed, incoming blocks MUST NOT change the retained package, candidate or verification result.
4. With no session or while collecting, check the transport structure, local bounds and session association. A failure enters Failed and reports its cause.

A receiver MUST NOT fall back to accepting plain UF2 as authorized firmware.

**Buffering.** Before keeping a block in an untrusted package buffer, the receiver MUST check its transport layout, count, index, address arithmetic, useful length, padding, local buffer bounds and session association. It does not need to decrypt the block or have a verified manifest. Buffering MUST NOT modify an eligible application, the trusted loader, keys, policy or installed-manifest storage.

**Storing plaintext.** Before storing an image chunk's plaintext, the receiver MUST:

1. Check its transport fields, useful address range, known map ordering and chosen candidate mapping against protected local address policy and fixed included-byte, chunk, metadata and storage limits, using checked arithmetic. If a verified manifest is available, require the chunk to lie wholly within one signed region before writing it. Reject any already observable coverage conflict. Buffered input is checked again when processed; having been received earlier does not make it trusted.
2. Apply the local encryption policy ([section 9.3](#93-encryption-policy)). For an encrypted chunk, select the provisioned AES key and verify and decrypt it as in [section 7.2](#72-independent-block-encryption). For a plaintext chunk, require a zero key identifier, nonce and tag.
3. Make sure the chosen destination is not boot-eligible while it is being modified ([section 8.3](#83-storage-and-recovery-choices)).
4. Write the useful plaintext bytes to the locally chosen candidate storage and retain `(A_i, U_i)` for that index. A simple staging layout uses protected slot stride S and slot offset S x (i - 1), after checking U_i <= C <= S; only U_i bytes belong to the image. Full-size support requires C = 436 and S at least 436, with S x N bytes of storage. S MAY be larger for storage alignment. Slots of 256 bytes are permitted only with a local image-chunk limit no greater than 256. Direct installation uses the individually validated A_i, not a common-base formula. Handle flash erase and program alignment without corrupting previously stored chunks, untouched gap bytes or protected state.

**Timing.** Image blocks MAY be processed before block 0 arrives, after manifest verification, or after full collection. Acceptance in any arrival order ([section 5](#5-package-layout)) does not require immediate processing.

**Manifest checks.** A receiver MAY defer manifest verification until [section 9.1](#91-candidate-verification-and-commit), but MUST complete it before copying a candidate as authorized firmware or committing eligibility. Earlier plaintext writes do not exempt it from any check.

Before parsing or retaining a processed manifest, apply the block's local encryption policy, authenticate and decrypt encrypted content under [section 7.2](#72-independent-block-encryption), and retain only the exact plaintext signed manifest in the provisional manifest buffer. A failed tag MUST NOT reach manifest parsing. A buffer-first receiver MAY retain the original encrypted block until processing, subject to the same checks.

### 8.2 Sessions

Use fixed local included-byte/block/map/storage limits, checked arithmetic and completeness tracking for the manifest and every image chunk. `numBlocks` MUST be at least 2 and no greater than the local block limit; `blockNo` MUST be less than `numBlocks`. Retain enough bounded address/length and conflict metadata to validate the complete map and earlier chunks. A sparse numerical address span MUST NOT determine buffer size or completeness.

The following are logical states, not required API or implementation names. Track receipt separately from processing: a buffered block can be received without its chunk having been decrypted or written.

| State | Event | Action |
| --- | --- | --- |
| No session | First SUF2 block fails an applicable check | Enter Failed without writing its candidate bytes |
| No session | First block passes transport checks | Start Collecting one update with its target family and count; establish an AES-key identifier only if this block is encrypted; buffer or process the block |
| Collecting | New matching block | Buffer or process it; mark received only after successful retention; mark a chunk processed only after its checks and plaintext storage succeed |
| Collecting | Manifest is processed | Authenticate/decrypt if encrypted, then check its length/count, signature, region policy and association; reconcile known descriptors and finish exact coverage/all region digests before authorization |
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

Local policy MAY permit direct writes at individually validated image addresses or map chunks to candidate storage. Unchecked package addresses MUST NOT select write destinations. **Storage mapping is not executable relocation:** it does not change any authenticated target address. Before starting the application, the platform MUST make every verified region available at its authenticated addresses, by copying or a platform mapping that preserves the checked bytes.

Gaps are absent bytes, not an instruction to erase, program, fill or hash the intervening address space. If a flash erase/program unit intersects both included and excluded bytes, the integration MUST preserve excluded bytes or reject that layout before destructive writes. Device configuration words, boot flash and other special regions require explicit protected local authorization, legal programming sequences and stable readback for every included byte; a valid package signature does not make those writes safe or allowed.

A sparse image also does not authorize executing unchecked gap contents. A verified-boot integration MUST ensure application executable bytes and stored firmware data required for its authorized boot state are covered by this verified image or an independently trusted platform mechanism. It MUST reject layouts or boot paths that would expose unauthenticated gap contents as executable firmware. Unmapped holes outside the device's memory do not require storage or reads.

The platform MAY choose any storage strategy preserving the verification and boot rules:

- **Separate staging:** receive plaintext into staging, verify it, then copy to an application destination. Re-verify staging immediately before destructive copying and verify the destination before commit.
- **Inactive application slot:** receive directly into a non-bootable slot; verify it in place and commit after the complete image passes.
- **Destructive recovery:** receive directly into the application area being replaced. Before any destructive write, durably invalidate its boot eligibility or ensure trusted boot verification rejects every incomplete state. A failed, reset or interrupted transfer may lose the old application; independent trusted recovery MUST remain available.

No particular strategy, journal or preservation of the previous application is mandatory. The integration MUST document its chosen strategy, flash limits and failure behavior. Rejection before destructive writes MUST leave the installed application unchanged; after those writes, recovery rather than old-image preservation may be the guarantee.

Package metadata cannot select or weaken this policy. Retained eligibility records, manifests, image maps, journals and slot selection are not trusted merely because a transfer began.

**Retained region table and storage mapping.** The exact signed manifest already contains every region start, length and digest. Boot verification at final target addresses MUST use that table and needs no separate transport chunk map. The platform MUST durably associate the manifest with its verified installed destination and preserve its exact M bytes. Reception and chunk-slot staging may still require `(A_i, U_i)` descriptors, for example 8 x N bytes, to prove exact coverage and locate candidate plaintext. Such a local storage map is not signing authorization. Validate its bounds and preserve authenticated target addresses before hashing or copying. If installation recovery reuses a staged candidate after reset, any necessary candidate-storage mapping must also be durable and revalidated; it may be discarded after verified installation when final-address reads no longer need it.

**Installation recovery.** Once reception and candidate verification ([section 9.1](#91-candidate-verification-and-commit), steps 1-3) have completed, the platform MAY recover an interrupted copy or commit without retransmission. After reset, it MUST repeat the manifest, policy, signature and complete stored-image checks in [section 9.2](#92-boot-verification) on the candidate, validate recovery-state fields and preserve the verified source through copying. Recovery need not reconstruct transport blocks or reception completeness; final destination verification and durable commit still follow [section 9.1](#91-candidate-verification-and-commit), steps 4-5. A journal can locate work, but cannot authorize firmware. If no complete candidate can be re-authenticated, recovery requires a fresh transfer.

## 9. Final and boot verification

### 9.1 Candidate verification and commit

After the manifest and all image blocks have been received, the receiver MUST finish any deferred processing and verification:

1. Process a buffered manifest under [section 8.1](#81-sector-classification-and-block-processing), including policy and GCM verification before parsing if encrypted. Check or recheck M/R against protected M_expected/R_expected, both name encodings, signature and protected product/region policy, including any configured expected starts or length constraints. Validate the complete reception map against the signed regions, exact per-region coverage and transport completeness. Metadata labels or matching total byte counts alone cannot authorize reception.
2. Process any buffered image blocks under [section 8.1](#81-sector-classification-and-block-processing).
3. Once every chunk is processed, freeze the candidate and any local storage map. Recompute each section 7.1 region digest from its actual stored plaintext, using a validated candidate mapping if needed. Read exactly each L_j included bytes, never gaps or unused staging-slot tails, and compare with D_j. Every region must pass.
4. If copying to another destination, re-verify the source immediately before destructive copying, preserve it through the copy and perform the same manifest, policy, signature and image-hash checks on the destination.
5. Durably store the exact M-byte plaintext signed manifest, including its region table, and its association with the verified destination, then commit boot eligibility as the final durable step.

**Commit invariant:** boot eligibility MUST NOT become durable until all included verified region bytes and the exact signed manifest containing their region table are durably stored and associated with that destination. This requirement applies across power loss and all included regions; the platform chooses the record layout and commit mechanism.

The final destination MUST pass verification before commit, regardless of processing strategy. An arrival-order hash or a hash of an input buffer alone does not verify bytes subsequently written elsewhere.

Candidate bytes, the verified manifest and any required local storage mapping MUST remain unchanged between verification and commit/use. The receiver may retain or discard ciphertext after processing, provided the duplicate-detection rules remain satisfied.

On failure, do not commit, execute or export the candidate as authorized firmware. Failed encryption MUST NOT fall back to signed-only processing.

### 9.2 Boot verification

Retain the exact M-byte signed manifest at a platform-defined location associated with the installed plaintext regions. Before every application start:

1. Require the retained manifest length to equal protected M_expected, R to equal R_expected in 1 ... 4, and M = 112 + 40 x R. Check magic, both name encodings and the sorted, maximal, nonempty region table.
2. Check the product name, derived included length and every signed region against protected local boot policy, including configured expected starts and length constraints. Validate each read range using wider arithmetic. Creator and timestamp are informational only.
3. Select the provisioned signing key and verify the signature, including low-S ranges.
4. Recompute each section 7.1 digest from exactly L_j installed plaintext bytes at S_j, excluding gaps and padding, and compare with its signed D_j. All regions must pass.

If any check fails, do not start the application; enter trusted recovery. No ciphertext, transport flags, AES key identifier, AES key, nonce, GCM tag or reception chunk map is required at boot. The signed manifest's region table is mandatory; never replace it with an unverified local table. Encryption information is not retained in the signed manifest; encryption policy applies only to package reception.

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

The region-table draft requires first magic `0x32465553` (`SUF2`), target MCU family IDs, the 40-byte transport header without a package identifier and flags 4/5. Its manifest has four-byte magic `SUF2`, a fixed-width 12-byte product name, unsigned key IDs, R at offset 20, informational timestamp/creator fields, R region entries and a final signature at offset 48 + 40 x R. Signing and GCM use `SUF2-REGION-MANIFEST` and `SUF2-REGION-BLOCK-AEAD`. Region digests are raw plaintext SHA-256.

Earlier contiguous and unreleased mapped-image contracts are not interchangeable. They may use opaque product IDs, different key widths/header sizes, `SUF2MFST` or `SUF2MAP1` manifests, signed N and descriptor-stream hashing. Do not reinterpret their bytes as this manifest or use their signing/AAD domains. Standard UF2 first magic is ignored; earlier flags 0/1 and 2/3 in recognized SUF2 framing are rejected before writes. Previous unreleased mapped drafts share flags 4/5 and may reach provisional writes before a manifest or cryptographic failure. This remains an unfrozen documentation-only revision, not a claim of published per-block version compatibility.

This revision changes signing and boot verification as well as manifest layout. Migration requires matching producers/receivers and rebuilt signed region manifests; changing only a parser, renaming a field or adding gaps to an old package is insufficient.

Future incompatible contracts MUST be distinguishable in every block before a receiver of this contract writes candidate plaintext. A different first magic value is one way to do this: old receivers then ignore those blocks ([section 8.1](#81-sector-classification-and-block-processing)). The family ID identifies the MCU and MUST NOT be repurposed as a format-version discriminator. Changing only the manifest magic is not enough, because image blocks may arrive first. A release name alone cannot distinguish incoming bytes.

A block carrying this contract's magic and expected target family ID but a layout or value this contract does not define is rejected, not ignored. Receivers MUST NOT infer a release, negotiate weaker checks or silently reinterpret incompatible layouts. Reserved bytes are not a substitute version or extension mechanism.

## 12. Explicit non-features

Anti-rollback or security counters, timestamps as authorization, extensible tags, compression, independently versioned components or multi-package transactions, bootloader self-update, resuming an interrupted reception, public-key recipient wrapping, key distribution and encryption at rest. Multiple address regions in one authenticated image are permitted; they share one authorization and commit decision.

## 13. Open items

This remains a design proposal, not a security-reviewed or hardware-validated format. Review the changed layout and block construction independently before freezing a release.

**Prototype support:** all current packers and firmware receivers use the standard UF2 first magic `0x0A324655`, not this draft's `SUF2` magic. They still use the former fixed SUF2 family ID `0x1E0424ED`, a package identifier and 68-byte transport header. Their signing-key IDs are 16-byte public-key hash prefixes; AES IDs in existing bundles and receivers are opaque 16-byte labels. Their earlier transport contract fixes `payloadSize` at 476 and limits image chunks to 256 bytes; unsigned integer key IDs, target MCU family IDs, the 40-byte header, normal 296-byte image declaration, variable image chunks up to 436 bytes and variable declared lengths are draft requirements only. No current packer or firmware receiver implements the new region manifest, exact-coverage rules, flags 4/5 or per-region boot verification. Python and .NET packers emit contiguous signed-only packages using flags 0. Portable firmware still implements contiguous flags 0/1, one package-wide encryption mode, a plaintext `SUF2MFST` manifest, and image-only `SUF2-CHUNK-AEAD` with chunk index k when keys and a supporting port are provisioned. It rejects flags 2/3 and 4/5 in recognized earlier-framing blocks and cannot receive encrypted manifests.

Current tools and receivers still use opaque 16-byte product IDs, supplied as 32 hexadecimal digits to the packers. They do not implement the 12-byte product name, timestamp/creator metadata, variable M or signed region-table verification. Their existing 256-byte manifests and boot checks remain unchanged. No implementation has migrated to this contract.

The browser dashboard preserves previous flags 0 for **None**, and experimentally emits earlier per-block flags 2/3 for **Firmware only** and **All blocks**, including encrypted manifests. It generates random nonces and rejects repeats within a package, but does not enforce shared lifetime accounting or guarantee uniqueness across packages and producers. This documented limitation does not relax section 7.2's requirements: the dashboard is not a fully conformant encrypted producer. A warning acknowledgement or local counter is not budget enforcement. See the [dashboard limits](../../host/direct/README.md#random-nonce-limitation).

Existing tests establish selected producer, transport and previous-receiver behaviors, not full conformance to this revision or hardware assurance.

All current host tools normalize to a contiguous image. Explicit HEX gap filling in the dashboard creates included filler bytes; it is not sparse region-table support. This documentation-only revision does not change parsers, emitted packages or installed loaders. Repackaging and migration require matching producers, receivers and durable region-manifest association.

| Task | Notes |
| --- | --- |
| Region-table migration | Migrate all packers and receivers to variable-length address-ordered chunks, flags 4/5, exact coverage and per-region final/boot verification |
| Integer key-ID provisioning | Define matching producer/device signing and AES ID maps and migrate key tooling; allow AES ID zero, reject zero signing IDs, unknown selections and ambiguous mappings without changing the actual AES-key lifetime budget |
| Encrypted producers | Enforce the shared AES-key lifetime invocation budget before enabling host encryption |
| Conformance coverage | Implement and report the remaining revised catalogue cases for each supported strategy |
| Test vectors | Publish one-to-four-region images in every encryption mode; include raw region digests, variable M, metadata, manifest GCM, changed-region attacks and reordered reception |
| Resource costs | Measure reception/candidate-map limits, manifest retention, duplicate fingerprints, per-region boot hashing, flash alignment and short-region overhead |
| Storage integrations | Demonstrate sparse candidate mapping, preservation of excluded bytes and interruption-safe map/image/manifest commit; separately authorize any special configuration regions |
| Release compatibility | Bind the first published contract to its release and matching implementations |

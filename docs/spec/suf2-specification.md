# SUF2 specification

SUF2 (Secured UF2) adds firmware authentication to a UF2-derived format. A package contains one signed manifest block and image blocks carrying 1 to 432 useful bytes each. A 256-byte image chunk is recommended for flash handling, not required by the format. Blocks may arrive in any order.

The manifest identifies the firmware, signs its target familyID and security_version, and signs one to four region entries, each containing a start address, length and SHA-256 digest of its plaintext bytes. Gaps are not image bytes. Before every application start, the device verifies the manifest's ECDSA P-256 signature, checks local policy and compares every installed region with its signed digest. Receiving or writing bytes does not authorize them to run.

**This specification defines a format and the checks a device must make. It does not define a secure bootloader.** Each integrator chooses the processing, storage and encryption policy that fits the product. The bootloader and platform enforce the checks and protect the trust chain.

> **Draft:** this contract is not frozen. The signed region table, variable-length manifest, HKDF-derived package keys and typed transport flags 8/9/10/11 are design requirements only; no current packer or receiver implements them. The dashboard experimentally emits an earlier direct-key, random-nonce encryption draft, not this construction. Prototype compatibility and remaining design work are listed in [section 13](#13-open-items).

```mermaid
flowchart TB
    subgraph file["SUF2 file: N + 1 blocks of 512 bytes, any arrival order"]
        direction LR
        b0["Block 0: manifest type"] ~~~ bx["Image blocks 1 ..."] ~~~ bn["Block N: image type"]
    end
    subgraph block["Every SUF2 block"]
        direction LR
        h["UF2-derived header: 32 bytes"] ~~~ p["Transport header: 44 bytes"] ~~~ c["Manifest or image: U bytes"] ~~~ r["Zero padding: 432 - U bytes"] ~~~ e["End magic: 4 bytes"]
    end
    file --> block
```

## 1. Scope

This document defines the wire format, cryptographic construction and receiver requirements. Optional AES-256-GCM protects each selected block's content in transit, including the manifest. Region digests always cover the plaintext image. The platform MAY independently encrypt stored firmware and its retained signed manifest under [section 8.3](#83-storage-and-recovery-choices); at-rest keys and mechanisms are outside this profile. Local transport-encryption policy is defined in [section 9.3](#93-encryption-policy). A signed security_version supports separately defined platform rollback policies; anti-rollback enforcement, key distribution and resumed reception are outside this profile's scope.

Receivers MAY buffer the complete package, stage encrypted blocks, process chunks incrementally, or combine these approaches. Arrival order does not require processing order. Destinations may be plaintext staging, an inactive application slot, or an application area overwritten under a local recovery policy.

These choices do not change the mandatory checks: receivers MUST enforce local bounds, verify each encrypted block before releasing its plaintext or parsing a decrypted manifest, and verify the manifest, local policy and complete installed image before committing boot eligibility. Loaders MUST verify the retained manifest and installed image on every boot. No strategy may make incomplete or unverified firmware bootable.

Platform responsibilities, including protection of the loader, keys and policy, are defined in [trust-chain.md](../reference/trust-chain.md). Storage and interruption requirements are in [section 8.3](#83-storage-and-recovery-choices).

For the security rationale, see [security-design.md](../security/security-design.md). For choosing a receiver strategy, see [design-guidelines.md](../implementers/design-guidelines.md).

### 1.1 Design considerations (informative)

1. **Self-describing, strictly interpreted transport blocks.** Each block carries its own framing, role/index, target address, useful length and encryption description. Using protected local keys and bounds, a receiver can parse its descriptor and, when encrypted, derive its key and verify/decrypt its content without another block or the manifest arriving first. Repeating the clear package salt supports that independence. This accommodates out-of-order filesystem sector writes and bounded incremental processing; recognized malformed or undefined input is rejected, not guessed or reinterpreted through a weaker fallback. Independence applies to block interpretation, not image authorization: session association, the signed manifest, complete reception coverage and every region digest are still required. Receivers may choose to buffer blocks rather than process them immediately.

2. **Simplicity before maximum payload efficiency.** The primary use case is USB file-copy updates, where the design assumes transport bandwidth makes framing and padding overhead acceptable. SUF2 therefore largely inherits UF2's 512-byte layout and address convention, favoring predictable sector handling, bounded buffers and straightforward parsing over minimizing transmitted bytes. Its custom magic and authentication envelope still make it UF2-derived, not standard UF2. The 256-byte image-chunk recommendation and repeated salt are deliberate simplicity trade-offs, not maximum-packing choices. USB bandwidth alone does not guarantee update speed: flash operations, cryptography and the USB implementation still need target-specific measurement. Other transports may have different bandwidth priorities.

3. **Incremental flash writes on storage-constrained boards.** Some MCUs and boards lack enough RAM to cache the complete package or image, and enough spare flash for a separate staging image. The format therefore permits receiving one complete 512-byte block, validating it and writing its useful plaintext directly to permitted candidate flash without waiting for the whole package or manifest. "Immediately" means after the applicable format, local bounds, session association and encryption-policy checks, including successful GCM verification before any decrypted plaintext is written. It does not mean writing raw or incomplete transport packets. The receiver still needs bounded working buffers and completeness, duplicate and coverage metadata, and must handle flash alignment safely. All writes remain provisional until the manifest, exact coverage and stored region digests pass. With destructive recovery, the old application may be lost; the candidate must remain ineligible and independent trusted recovery must survive, as required by section 8.3. Buffer-first receivers remain permitted.

## 2. Conventions

Requirement words MUST, MUST NOT, SHOULD and MAY are used in the RFC 2119 sense.

- `u32` is an unsigned 4-byte little-endian integer, as in UF2.
- `u64` is an unsigned 8-byte little-endian integer.
- `bytes[n]` is a string of n bytes, stored and hashed in the order shown. Magic byte sequences, encoded names, package salts, digests and tags are byte strings; signing and encryption master-key IDs use `u32`. Nonces are constructed locally, not serialized. The signature holds two big-endian integers ([section 7](#7-cryptographic-construction)).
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
- **Block number b:** the global transport index from 0 to N, shared by manifest and image blocks. This profile requires manifest type at zero and image type at every other index.
- **Image map:** the reception-time address-ordered sequence of chosen chunk addresses and useful lengths, `(A_i, U_i)`, for image block numbers i = 1 ... N. The map must cover signed regions exactly, but chunk boundaries are not signed or needed for final-address boot verification.
- **Manifest length M:** exactly `120 + 40 x R` useful bytes, from 160 to 280, carried entirely in manifest block zero.
- **Included length L:** the sum of all signed region lengths. It is derived, not a separate manifest field. Likewise B is the first region's start and N is the transport image-chunk count, not a signed manifest field.
- **Stored content:** the useful manifest or image bytes carried in one block, either plaintext or ciphertext according to that block's transport flags. Padding, package salt and tag are not content bytes.
- **Encryption master key K_master:** a provisioned 32-byte secret used only as HKDF input for this profile, never directly as an AES-GCM key.
- **Package salt:** a fresh producer-generated 16-byte value for one encryption run, repeated in every encrypted block. Plaintext blocks carry an unused zero placeholder.
- **Package key K_pkg:** the 32-byte AES-GCM key derived from K_master and the package salt under section 7.2.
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
| 12 | 4 | `targetAddr`: manifest byte offset for manifest blocks (currently 0); A_i, the intended address of image chunk i |
| 16 | 4 | `payloadSize`: number of payload bytes used in `data`, at most 476 |
| 20 | 4 | `blockNo`: global sequential block number b = 0 ... N; zero requires manifest type, 1 ... N require image type |
| 24 | 4 | `numBlocks`: total number of blocks in the file, N + 1, where N is the transport image-chunk count |
| 28 | 4 | `familyID`: target MCU family identifier, as in UF2 |
| 32 | 476 | `data`: payload area, with unused bytes zero-padded |
| 508 | 4 | `magicEnd`: final magic number, `0x0AB16F30` |

All three magic values identify the block as SUF2. A receiver collects it only when its `familyID present` flag is set and its family ID matches the target's protected local configuration.

### Flags

Producers MUST set the outer header's `flags` to `0x00002001`, consisting only of:

- `0x00000001` - **not main flash:** the block's payload is not raw firmware to write directly to main flash.
- `0x00002000` - **familyID present:** the header field at offset 28 contains the family identifier.

No other outer header flag bits are permitted in recognized SUF2 input. Classification and rejection follow [section 8.1](#81-sector-classification-and-block-processing). These flags are separate from the payload's transport flags, which select manifest/image type and plaintext/encrypted content.

The `not main flash` flag remains set as an additional safeguard for tools that interpret the inherited flags. It does not restore standard UF2 recognition or provide authentication.

### Family ID

Producers MUST set `familyID` to the target MCU family identifier used for ordinary UF2 on that platform. SUF2 does not reserve a format-specific family ID: the first magic word identifies SUF2. The same target family ID MUST appear in every block and in the signed manifest. Family ID does not distinguish manifest and image content; the transport flags do.

A receiver MUST compare each outer family field against its protected local target-family configuration and ignore blocks for other families or without the `familyID present` flag, as specified in [section 8.1](#81-sector-classification-and-block-processing). This early match is transport filtering, not authorization. Before authorizing the image, require the signed manifest familyID to equal every collected block's familyID and the protected target family. At boot, require the retained signed familyID to match that protected target again. Signed product and address policy remain mandatory.

### Payload size

The SUF2 transport header occupies 44 bytes of the 476-byte `data` area, leaving at most 432 useful content bytes. Producers SHOULD use 256-byte image chunks when practical for the target's flash handling; their normal declared payload is 300 bytes. The format does not require that chunk size.

`payloadSize` MUST be a multiple of 4, as in UF2, and MUST satisfy `44 + U <= payloadSize <= 476`. Producers MAY include zero padding in the declared payload. The smallest permitted declaration is `4 x ceil((44 + U) / 4)`. Receivers MUST validate U before this calculation and reject an invalid declaration before retaining or processing recognized SUF2 blocks. Both U and `payloadSize` MAY differ between image blocks in one package.

Image-typed blocks MUST have `1 <= U <= 432` and blockNo in 1 ... N. Manifest block zero carries the complete manifest with U = M, one of 160, 200, 240 or 280 bytes. Before buffering or decryption, require an allowed length no greater than the protected M_max = 120 + 40 x R_max; after authenticated decryption if encrypted, require U = 120 + 40 x R with 1 <= R <= R_max under section 6. A short image chunk MAY retain a 300-byte declaration with padding, or use a smaller permitted declaration. For example, image U = 1 permits `payloadSize = 48`, U = 256 normally uses 300, and U = 432 requires 476. Minimal manifest declarations are 204, 244, 284 and 324 respectively.

The complete transport block remains 512 bytes. Every `data` byte after the U stored content bytes MUST be zero, whether included in the declared payload or outside it. Padding does not enlarge U or introduce additional metadata.

### SUF2 payload

The authentication/encryption envelope is entirely inside the inherited UF2 `data` field; it is not an additional outer transport header. A SUF2-aware receiver is required to extract useful plaintext rather than write the envelope as raw firmware. Interpret `targetAddr` according to the explicit block type: an image address or a manifest byte offset, never according to blockNo.

The SUF2 data-area layout is below. Offsets are relative to the start of UF2 `data`, which begins at byte 32 of the complete block; sizes are in bytes. Content starts at offset 44 and occupies exactly U bytes. The remaining `432 - U` bytes are zero padding. The package salt supplies encryption-key derivation and encrypted-session association, not signing authorization or a required identifier for signed-only packages.

| Offset | Size | Value |
| --- | --- | --- |
| 0 | 4 | Useful content length, U (`u32`); normally 256 |
| 4 | 4 | Transport flags (`u32`): 8/9 for plaintext/encrypted image; 10/11 for plaintext/encrypted manifest |
| 8 | 4 | Encryption master-key identifier (`u32`); unused zero placeholder for plaintext content |
| 12 | 16 | Package salt; repeated in every encrypted block, zero for plaintext content |
| 28 | 16 | Per-block GCM tag; zero for plaintext content |
| 44 | U | Manifest or stored image chunk |
| 44 + U | 432 - U | Zero padding; all bytes MUST be zero |

Receivers MUST reject nonzero padding before processing content, including bytes outside the declared `payloadSize`. Padding is excluded from image hashes and GCM input. A block with U = 432 has no data-area padding.

The salt field remains clear even in an encrypted manifest block, so every encrypted block can be decrypted independently of manifest arrival. There is no transmitted nonce field: derive the 12-byte nonce from global blockNo under section 7.2. Repeating a 16-byte salt instead of the previous 12-byte nonce increases the header by four bytes; it does not shrink the physical 512-byte block.

Exactly one manifest-typed block carries the complete signed manifest, with U = M, either as plaintext or as M ciphertext bytes. Its encryption choice is independent of every image block. If encrypted, the receiver MUST authenticate and decrypt it before parsing the manifest or checking its signature. Multi-block manifests are not part of this profile.

**Where the manifest is stored is a bootloader choice.** Local policy selects its fixed-capacity reception buffer and retained manifest location; package addresses do not. The received manifest MUST remain separate from the installed manifest until verified commit. Boot verification retains the exact M-byte signed manifest, which includes its region table, not transport blocks or transport chunk boundaries. Any platform record carrying M must satisfy the protected R_max/M_max bounds and the signed count/length relationship.

For a manifest-typed block, `targetAddr` means a byte offset within the locally selected manifest buffer. This profile requires blockNo zero, offset zero and U = M, giving exact coverage of one complete manifest. Receivers MUST reject a manifest at any other index, nonzero offsets or invalid lengths before buffering/decryption; after decryption, reject any mismatch between U and the signed R. Retransmission of the identical original block at zero remains permitted. The offset is never a flash destination; zero is not an instruction to write at address zero. Future fragmentation is discussed in [section 6.4](#64-future-manifest-fragmentation-informative).

**Image blocks carry their intended addresses, as in UF2.** Producers MUST use the addresses in [section 5](#5-package-layout), whether chunks are encrypted or not. `targetAddr` identifies the first useful plaintext byte, not the transport header or ciphertext storage. Receivers MUST validate it under [sections 4](#4-package-association) and [5](#5-package-layout) before using the storage mapping in [section 8.3](#83-storage-and-recovery-choices).

### Transport flags

Transport flags encode both block type and encryption without enlarging the 44-byte header:

| Value | Block type | Content |
| --- | --- | --- |
| 8 (`0x08`) | Image | Plaintext |
| 9 (`0x09`) | Image | Encrypted |
| 10 (`0x0A`) | Manifest | Plaintext |
| 11 (`0x0B`) | Manifest | Encrypted |

Bit 3 MUST be set as this typed-profile discriminator. Bit 1 selects manifest (set) or image (clear); bit 0 selects encryption. Bit 2 and bits 4 ... 31 are reserved and MUST be zero. Require exactly one of the four values above, not merely a matching discriminator bit. Earlier values 0/1, 2/3, 4/5 and 6/7 MUST be rejected before content processing, including image-first delivery. This is a fixed contract, not extension negotiation.

This profile fixes the manifest at `blockNo = 0`, with image blocks numbered 1 ... N. The explicit type MUST agree with that index rule. Reject an image at zero or a manifest at a nonzero index before buffering, key derivation, decryption or candidate writes. The fixed position does not require manifest-first arrival or processing.

Plaintext blocks (flags 8 or 10) MUST have a zero encryption master-key identifier, package salt and tag. These are unused canonical placeholders: receivers MUST NOT look up a master key or derive K_pkg for plaintext blocks. Encrypted blocks (flags 9 or 11) MUST select a provisioned nonzero master-key identifier and carry the package salt and their own GCM tag. Key ID zero MUST be rejected on encrypted blocks, without lookup, derivation or a plaintext fallback. All encrypted blocks in one package MUST select the same master-key identifier and package salt; plaintext blocks still carry zeros. Bit 0 determines encryption, subject to these canonical key-ID rules. None of these transport fields is signed; GCM AAD binds the full flags, including type.

## 4. Package association

SUF2 carries no separate signed-image identifier. Salts associate encrypted runs but do not identify a unique signed manifest. A receiver collects one update per session, including blocks received before the manifest. A producer MUST NOT interleave different updates in that session; starting another update requires a local reset under [section 8.2](#82-sessions).

The receiver MUST require the same target `familyID` and `numBlocks` in every collected block. The manifest's signed familyID MUST equal that collected family and the protected target family, regardless of encryption mode; any mismatch fails the uncommitted session. Transport flags MAY differ between blocks within the type/index rules. The first encrypted block establishes the session's nonzero encryption master-key identifier and exact 16-byte package salt; every subsequent encrypted block MUST match both before processing. When encrypted content is first processed, derive K_pkg once and cache it for this session under section 7.2. Plaintext zero placeholders neither establish, reset nor change the selection or cached key. Track selection presence separately from the salt: an all-zero generated salt is valid, not an unset marker.

Track receipt and processing of manifest block zero separately. When it processes that block, the receiver MUST first authenticate and decrypt its content if encrypted, then validate its structure and retain the exact plaintext signed manifest. It MUST verify the manifest, reconcile its length with R, and require all N image chunks to cover the signed region table exactly before authorization. N is a bounded transport claim, not signed metadata. Verification may be deferred under [section 8.1](#81-sector-classification-and-block-processing). A manifest at another index or a conflicting original block at an existing index MUST fail collection; never replace the retained manifest or reinterpret an index's type.

Magic values, family matching, counts, matching salts and valid GCM tags do not identify one exact signed image. Different salts or master-key IDs fail encrypted-session association early. Signed-only updates carry no package identifier, and a master-key holder can deliberately create matching-salt mixed content. Conflicting duplicates or counts fail collection immediately; otherwise, data outside or missing from the signed regions MUST fail exact-coverage checks, and substituted region bytes MUST fail their signed digests. Earlier writes remain provisional and may already have affected a destructive-recovery candidate. Salt association does not relax final verification, commit or boot requirements.

Image addresses do not imply a common base by subtracting a chunk offset. The receiver MUST build and validate the reception image map from `targetAddr` and U under section 5, including blocks received before the manifest. The signature authenticates region addresses, lengths and digests; exact chunk coverage and final plaintext hashing bind the received image to that table. The manifest signature alone or a valid GCM tag does not prove that every required image byte was received or stored correctly.

Until the manifest has been checked, these values are only claims. They allow bounded provisional writes at locally chosen offsets, nothing more.

## 5. Package layout

An image contains L included bytes in one to four regions. Producers MUST retain every included byte at its intended address and reject overlaps, even identical ones. They MUST NOT silently rebase addresses, discard regions or fill gaps. An explicitly selected fill operation creates real included image bytes; it is not sparse transport. More than four maximal regions MUST be reported and rejected, not silently reduced by filling gaps or dropping bytes.

Producers MUST merge adjacent included bytes into maximal regions, sort regions by increasing address, and divide each region into contiguous chunks of 1 to 432 bytes. Chunks MUST NOT span gaps. Producers SHOULD choose 256-byte chunks where practical for flash handling, but MAY use other lengths, including mixed lengths within one region.

The canonical sequence orders the chosen chunks by address; it does not impose a fixed chunking grid. N is the actual chosen image-chunk count, not a value inferred from L or a signed field. With the recommended 256-byte splitting policy, N is the sum of `ceil(region length / 256)`; other policies can produce different counts and boundaries. Both L and N MUST be nonzero. Re-splitting an unchanged region does not change its digest or signing authorization.

The package contains one manifest block and N image blocks. Number all blocks globally from 0 to N, with no gaps or repeated indices. The manifest is zero; image block numbers i = 1 ... N also define address order:

| blockNo | targetAddr | Canonical content | Useful bytes |
| --- | --- | --- | --- |
| 0 | 0 (manifest offset) | Manifest-typed content | M-byte manifest, from 160 to 280 |
| i = 1 ... N | A_i | Image-typed plaintext chunk P_i | U_i, from 1 to 432 |

In every block, `numBlocks` MUST equal N + 1, without arithmetic overflow. In canonical image order (increasing global indices after excluding the manifest):

- Every U_i MUST be from 1 to 432.
- A_1 MUST equal S_0, the first signed region's start.
- For each consecutive pair, A_(i+1) MUST be at least A_i + U_i. Smaller values are overlapping or out of order and MUST be rejected.
- If A_(i+1) equals A_i + U_i, the chunks are adjacent and MAY have different lengths. A chunk shorter than 256 bytes MAY be followed immediately by another chunk.
- If A_(i+1) is greater than A_i + U_i, the gap is permitted, including after a short non-final chunk. Its bytes are absent from the package and digest.
- Every chunk MUST lie entirely within one signed region. Chunks MUST NOT span a gap, omit signed bytes or carry bytes outside the signed regions.
- Within each region, the first chunk MUST start at S_j, consecutive chunks MUST meet without gaps or overlaps, and the last chunk MUST end exactly at S_j + L_j. The sum of all U_i MUST equal the derived included length L.
- All global indices 0 ... N MUST be received, including the one manifest and every image chunk. Every image chunk MUST be processed. Exact region coverage and session completeness are both required; a valid digest over pre-existing bytes cannot substitute for missing reception.

All content after U MUST be zero. Padding is excluded from region digests and GCM input and MUST be checked before processing a block. Any ordering, overlap or canonicality conflict observable in retained descriptors MUST be rejected; checks requiring missing descriptors or the manifest MUST finish before authorization.

Address calculations MUST NOT wrap: each A_i MUST fit u32, and the last useful byte of each chunk (A_i + U_i - 1) MUST be no greater than `0xFFFFFFFF`. N + 1 MUST fit the outer transport count. Use checked or wider arithmetic for exclusive ends, sums and counts; do not truncate overflowing values. The numerical span between the lowest and highest region is not the image length or required storage size.

Before the manifest is verified, the receiver can still bound writes using the transport fields:

- **Claimed count:** N = numBlocks - 1, bounded by the fixed local chunk and metadata limits.
- **Minimum included length:** N bytes, since every image chunk is nonempty. N MUST fit the local included-byte limit before any image write. Actual L MUST satisfy N <= L <= 432 x N, using wider arithmetic.
- **Received lengths:** maintain a checked sum of unique image U values, excluding duplicates; it MUST fit local limits and eventually equal the sum of signed region lengths. A matching total alone does not prove exact per-region coverage.
- **Each chunk:** its useful address range and local candidate mapping MUST fit local limits before it is written.
- **Target address:** each useful range MUST satisfy protected local address policy before plaintext writes, even if the manifest has not arrived. No address-span-sized allocation or gap write may be inferred from sparse headers. These checks are provisional; signed region policy, exact coverage and every region digest must pass before authorization.

A receiver MAY impose a protected local image-chunk capacity C, from 1 to 432 bytes. It MUST document that limit and reject U_i greater than C before decryption or plaintext storage. C limits image chunks, not manifest bytes. Size the fixed manifest capacity from M_max; encrypted-manifest processing needs a plaintext buffer covering max(C, M_max). Supporting R_max = 4 requires M_max = 280. Storage and decryption buffers must cover their supported block roles.

For a region of 257 bytes at `0x08000000` and another of 12 bytes at `0x1FFF0000`, R = 2 and M = 200. This example targets a bootloader with R_max = 4 and a fixed 280-byte manifest capacity; the package uses only 200 manifest bytes. Recommended 256-byte splitting gives L = 269 and N = 3. The package has four blocks (2,048 bytes), without filling the gap. A receiver with local capacity C = 256 and 256-byte staging slots at `0x20000000` could map them as follows:

| Block | Useful content | targetAddr | Example staging address |
| --- | --- | --- | --- |
| 0 | 200-byte manifest (manifest type) | `0` | Bootloader-selected manifest buffer |
| 1 | 256 image bytes (image type) | `0x08000000` | `0x20000000` |
| 2 | 1 image byte (image type) | `0x08000100` | `0x20000100` |
| 3 | 12 image bytes | `0x1FFF0000` | `0x20000200` |

With image `payloadSize = 300`, block 2 has 255 padding bytes inside the declared payload and 176 outside it; block 3 has 244 inside and 176 outside. Block 1 has 176 padding bytes outside the declared payload. The manifest's minimal declaration is 244, with 232 zero padding bytes outside it. Encryption changes neither useful lengths nor addresses. The image slot offset is 256 x (i - 1), so three slots need 768 bytes despite L = 269; no manifest slot or separate index-to-slot association is needed. Unused tails are not image bytes. These local maps are for reception/staging, not signing authorization or final-address boot verification. The two signed region entries are retained within the manifest. Staging addresses are examples, not package fields.

A producer could instead choose one 257-byte chunk for the first region and one 12-byte chunk for the second: N = 2 and the package is 1,536 bytes. This needs a receiver supporting U = 257 and a suitable storage mapping, not the 256-byte slots above. The addressed image bytes, region table and signed manifest may remain unchanged. Rebuild transport numbering/counts and, if encrypted, start a new encryption run with a fresh package salt and re-encrypt every encrypted block under the new K_pkg. Do not reuse old ciphertext under changed AAD.

A package is 512 x (N + 1) bytes, about twice the included-byte size for large regions using mostly full 256-byte chunks. Many short chunks increase that ratio; larger chunks reduce it and gaps themselves consume no blocks. The 256-byte recommendation fits common flash programming pages, not every device. Each platform still has to handle its own erase and program alignment without corrupting gaps or other included regions.

This overhead is accepted in favor of simplicity for the primary USB-update use case; see [the format rationale](../why-suf2.md#why-use-uf2).

Producers SHOULD emit blocks in ascending order. Receivers MUST accept any order, including the highest-numbered block first. Neither USB delivery nor filesystem write order establishes image order.

## 6. Manifest

The manifest contains a 56-byte header, exactly R region entries of 40 bytes each, and one 64-byte signature. Require `1 <= R <= 4` and `M = 120 + 40 x R`: 160, 200, 240 or 280 bytes. It fits entirely in block zero; it is not padded to 256 bytes. Unused region entries are omitted, not serialized. Transport padding follows the M useful bytes and is not manifest data.

**Fixed capacity, bounded variable count.** The bootloader MUST know its protected maximum region count R_max, from build-time or trusted provisioning configuration. Validate 1 <= R_max <= 4 before use and allocate fixed capacity M_max = 120 + 40 x R_max. The package MAY use any 1 <= R <= R_max, with only its used entries serialized. For R_max = 4, the buffer is always 280 bytes, while received M may be 160, 200, 240 or 280. Never resize the buffer or raise R_max from incoming metadata.

Before buffering/decryption, require manifest type at block zero, offset zero and U in the permitted length set for R_max. After authenticated decryption if encrypted, validate R and require U = M = 120 + 40 x R before using table or signature offsets. A change in toolchain layout may change the signed count within the cap without changing the receiver's buffer. This does not permit filling gaps, discarding bytes or bypassing protected address/region policy.

Offsets are relative to the start of the plaintext manifest, carried as plaintext or ciphertext at UF2 data[44..44 + M - 1] in the manifest-typed block; sizes are in bytes.

| Offset | Size | Value |
| --- | --- | --- |
| 0 | 4 | Manifest magic, ASCII `SUF2` (53 55 46 32) |
| 4 | 12 | Product name; fixed-width printable ASCII, zero-padded when shorter |
| 16 | 4 | Signing-key identifier (`u32`) |
| 20 | 4 | Region count, R (`u32`), from 1 to 4 |
| 24 | 8 | Creation timestamp (`u64`), UTC Unix seconds; zero means unknown |
| 32 | 16 | Creator name; null-terminated printable ASCII, zero-padded; informational only |
| 48 | 4 | security_version (`u32`); signed input for optional platform rollback policy |
| 52 | 4 | familyID (`u32`); signed target MCU family, matching every collected block and protected target configuration |
| 56 | 40 x R | Signed region table, in increasing address order |
| 56 + 40 x R | 64 | ECDSA signature, r followed by s |

Each region entry j = 0 ... R - 1 has the following layout, with offsets relative to that entry:

| Offset | Size | Value |
| --- | --- | --- |
| 0 | 4 | Region start address, S_j (`u32`) |
| 4 | 4 | Region plaintext length, L_j (`u32`), nonzero |
| 8 | 32 | SHA-256 digest, D_j, of exactly L_j plaintext bytes |

Rules:

- Reject R outside 1 ... R_max, M above M_max or any M not equal to `120 + 40 x R` before using table or signature offsets.
- Require manifest familyID to equal the protected target family and every collected block's outer familyID before authorization. This is signed firmware metadata, not a transport-only label; it MUST remain unchanged when selecting encryption modes or re-chunking. Changing it requires a new signature. A matching label does not itself prove instruction-set or board compatibility; local image, entry and address policy still applies.
- Region starts and lengths MUST fit u32, and each last included address `S_j + L_j - 1` MUST fit u32. Use wider arithmetic for exclusive ends and sums.
- Entries MUST describe maximal nonempty regions in increasing address order. Require `S_(j+1) > S_j + L_j`: overlapping, out-of-order or adjacent entries MUST be rejected. Producers merge adjacent source bytes before constructing entries.
- B and L are derived from the region table, not duplicated in the manifest. Neither B nor any region start is an entry point or staging base. The table does not authorize gap bytes.
- Require `R <= N <= L <= 432 x N`, using wider arithmetic, and exact coverage under section 5. N is not signed and may change with valid transport re-chunking.
- Validate both name encodings under [section 6.1](#61-identifiers). Check the product name, derived included length, chunk limits and every signed region against protected local policy. The platform selects and validates its application entry mechanism separately.
- A bootloader that knows its section layout MAY impose additional protected expected starts and permitted lengths or exact sizes for each region. Enforce those configured constraints when present, with a documented mapping for the accepted region counts. A bounded count/fixed buffer does not replace mandatory range/arithmetic checks, signature verification, exact reception coverage or every region's plaintext digest; all must still pass before authorization and on boot as applicable.
- There are no reserved manifest bytes in this layout. Do not append unused entries, arbitrary metadata or padding before the signature.

A plaintext manifest exposes the product and creator names, creation timestamp, security_version, familyID, signing-key identifier, region addresses/lengths and digests; those digests permit confirmation of guessed region contents. Encrypting the manifest-typed block hides those bytes in transit, but does not hide UF2 or transport headers. Target family and master-key identifiers, salt, type, block count, all chunk addresses and useful lengths remain visible. Regions and included length can be reconstructed from complete image transport. The retained manifest, including its region table, is plaintext for boot verification.

Clear family/key labels, addresses and counts can still permit traffic correlation. Manifest encryption does not provide traffic anonymity.

### 6.1 Identifiers

- **Product name:** vendor-assigned fixed-width 12-byte printable ASCII field.
  - It carries 0 to 12 printable ASCII bytes (`0x20` to `0x7E`). Shorter names MUST be zero-padded; after the first null, every remaining byte MUST be zero. A full 12-character name has no null terminator and is valid.
  - The empty name is permitted and encoded as 12 zero bytes. It MUST pass the same protected local name policy as any other name; it is not a wildcard or a default authorization path.
  - Producers MUST reject text inputs longer than 12 characters or containing a null byte, control character or non-ASCII character. They MUST NOT silently truncate, trim or change case.
  - Receivers MUST inspect at most 12 bytes, validate canonical encoding and compare the full field byte for byte, case-sensitively, against protected locally accepted names. Do not use unbounded C-string operations. Spaces are significant.
  - The name is a stable product code, not a changeable marketing label. For example, `SENSOR-A` is encoded as eight ASCII bytes followed by four zero bytes. The encoded name is signed; it is not a digest.
- **Signing-key identifier:** provisioning-assigned `u32` from 1 to `0xFFFFFFFF`, selecting a provisioned P-256 public key. Zero is invalid because authentication is mandatory. It is not derived from a hash of the key, and a package-carried key is never trusted.
- **Encryption master-key identifier (transport only):** provisioning-assigned `u32` from 1 to `0xFFFFFFFF`, selecting a provisioned 32-byte K_master on encrypted blocks. The AES-GCM key is derived, not directly provisioned. Zero is invalid for encrypted content and reserved for unused plaintext placeholders. Reject zero master-key assignments during provisioning and producer validation. Plaintext blocks MUST NOT select a master key. Devices sharing a master key use the same identifier.

Both key identifiers are unsigned 32-bit little-endian integers, not key material. Producer and provisioning inputs MUST be validated before encoding, without truncation or wraparound. Provisioning MUST establish protected identifier-to-key mappings, and producers must use the matching assigned identifiers. IDs MUST be unique within each device's signing-key set and within its encryption master-key set; those are separate namespaces, so the same numeric ID MAY appear once in each. Duplicate IDs within a namespace MUST be rejected as ambiguous configuration. Unknown IDs MUST be rejected without fallback to a default key or an unsigned path.

Devices receiving the same signed package must map its signing-key ID to the authorized public key. Changing that ID changes signed manifest bytes and requires a new signature. Changing an encryption master-key ID or any encrypted-block input requires a fresh package salt and re-encryption of every encrypted block. Reassigning IDs does not make reuse of a salt under the same actual master key safe.

### 6.2 Informational creation metadata

The creation timestamp is unsigned 64-bit little-endian Unix time: seconds since `1970-01-01T00:00:00Z`, with zero indicating unknown or omitted time. It is producer-supplied information, not trusted device time, an anti-rollback counter or proof of freshness.

The creator name is a 16-byte null-terminated printable ASCII string. It permits 0 to 15 characters before a required null terminator, with all bytes after the first null zero. Empty is 16 zero bytes. Producers MUST reject overlong text, embedded nulls, control characters and non-ASCII characters, without truncation, trimming or case changes. Receivers MUST validate it within the 16-byte field.

Both fields are signed for integrity, but MUST NOT select keys, change policy, authorize a person or bypass image checks. A creator string is an informational label, not authenticated user identity. Neither field proves when or by whom the image was actually built. In plaintext manifests these values are public; avoid unnecessary personal information. Zero/empty values need no default-identity fallback.

### 6.3 Signed security version

security_version is an unsigned 32-bit little-endian value from 0 to `0xFFFFFFFF`, included in the signed header. Zero is a valid initial value, not an absent-field marker. Producers MUST validate it before encoding, without truncation or wraparound; they MUST NOT infer it from the informational timestamp or creator. Changing it changes signed bytes and requires a new signature and, for encrypted output, a fresh encryption run.

This field is intended as a product-assigned security counter, not a format version, semantic release version or wall-clock time. The profile does not define a minimum accepted value, counter advancement, protected persistent storage or a rollback-enforcement algorithm. Without separately implemented platform policy, an older correctly signed image remains acceptable regardless of its security_version.

An integration MAY define rollback policy using this field only after signature verification. Such a policy needs its own protected state, interruption/recovery rules and enforcement across applicable installation and boot paths. Incoming metadata cannot set or relax that policy. Retain the exact signed field with the manifest; no format change is needed merely to introduce such a separately specified policy.

### 6.4 Future manifest fragmentation (informative)

Explicit block types and manifest byte offsets describe content independently of arrival order. A later profile could support a manifest larger than one transport block, but would need a new per-block discriminator and its own numbering rules. This profile fixes one complete manifest at block zero and does not accept fragments.

A future fragmented profile would need bounded reassembly within a protected manifest capacity and a validated total length. Each manifest fragment's offset and useful length would describe a range within that local buffer, not a flash destination. Wider arithmetic would reject out-of-range ends; distinct fragments would require exact, non-overlapping coverage with no missing bytes. Identical retransmission at one global index would remain a duplicate, not additional coverage. Authenticate each encrypted fragment before using its plaintext, and check the signature only after the complete signed manifest is assembled.

Manifest and image fragments would share one globally unique block-number sequence and thus distinct block-number nonces under K_pkg. A future profile must also define its count, local resource and failure rules and an incompatible per-block discriminator under section 11, including image-first delivery. These considerations do not authorize extensions under the current flags.

## 7. Cryptographic construction

### 7.1 Whole-image authorization

The signature authorizes the target familyID, every region start, length and plaintext digest, plus the other manifest metadata. Transport encryption fields and chosen chunk boundaries are not signed. There is no separate digest of encrypted data and no whole-image GCM operation.

- **Region digest D_j** = SHA-256 of exactly the L_j plaintext bytes in region j, in increasing address order starting at S_j.
- **Signed message** = `"SUF2-REGION-MANIFEST"` || `0x00` || manifest[0..M - 65].
- **Signature** = ECDSA P-256 with SHA-256 over the signed message.

Region digests contain raw plaintext only: no domain prefix, address/length descriptor, transport header, nonce, tag, padding or gap bytes. The signed table separately binds each digest to its start and length. Do not substitute one digest of concatenated regions or the earlier `SUF2-MAPPED-IMAGE` descriptor stream.

The signed message covers the exact serialized header and all R entries, excluding only the final 64-byte signature. Its length is `77 + 40 x R`: 117, 157, 197 or 237 bytes. It is not a re-encoded manifest or a signature over only the region digests.

Re-splitting identical signed regions into different valid transport chunks may change N but does not change region digests or the signed manifest. Receivers MUST still prove exact received coverage before authorization. Changing familyID, security_version, a region address, length, digest or creation metadata changes signed bytes and requires a new signature.

Before hashing, validate the signed region table, all local bounds and any candidate-storage mapping. Stream the plaintext view of each region's actual stored content through its own SHA-256 state, reading exactly its signed length. Platform storage encryption does not change this digest input; use its decrypted read view, not stored ciphertext. Any modified included plaintext byte must fail its region digest. At final addresses, no retained transport chunk map is needed to repeat these checks.

Hash the signed message once with SHA-256. Implementations MUST NOT hash twice by passing a hash to a library call that expects a message. Store `r || s` as two 32-byte big-endian integers.

With n the P-256 group order (`0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551`), require 1 <= r <= n - 1 and 1 <= s <= (n - 1) / 2. Producers MUST replace a larger s with n - s; verifiers MUST reject out-of-range values. Low-S rejects the alternate high-S form of a valid signature.

### 7.2 Independent block encryption

**Package-key derivation.** Provision a uniformly random 32-byte K_master dedicated to this SUF2 derivation profile. It MUST NOT be used directly as an AES-GCM key or for another protocol. For each new encryption run, generate one fresh 16-byte package_salt with a cryptographically secure random generator. Use [RFC 5869 HKDF](https://www.rfc-editor.org/rfc/rfc5869.html) with SHA-256, both Extract and Expand:

```text
PRK   = HKDF-Extract(salt = package_salt, IKM = K_master)
K_pkg = HKDF-Expand(PRK, info = "SUF2-PACKAGE-AEAD-v1", L = 32)
nonce = u32(blockNo) || bytes[8] of zero
```

The info string is exactly 20 ASCII bytes, with no terminator. K_pkg is 32 bytes. The nonce is exactly 12 bytes: the actual global block number encoded little-endian, then eight zero bytes. It is constructed locally and never transmitted. Manifest zero and images 1 ... N share one namespace; image nonces MUST NOT use the zero-based staging-slot index i - 1 or restart numbering by type. The same block number in a different fresh-salt package uses a different derived key.

**Receiver key cache.** Bind the nonzero master-key ID and exact salt when the first encrypted block is retained. Derive K_pkg exactly once when encrypted content is first processed, then reuse that cached key for all later encrypted blocks in the session, including deferred processing. Before using the cache, require exact ID/salt equality; a mismatch fails the session without selecting or deriving another key. Plaintext blocks neither derive a key nor alter the cache. Derivation errors or a missing/invalid already-initialized cache fail the session and are reported, not silently rederived. Discard the cached key and selection on local reset; never reuse a previous session's cache. Buffer-only collection may defer derivation, and signed-only sessions require none.

For encrypted block b = `blockNo` with useful length U:

- **AAD** = `"SUF2-PACKAGE-BLOCK-AEAD"` || `0x00` || `u32(familyID)` || `u32(transport flags)` || `u32(encryption master-key identifier)` || `u32(numBlocks)` || `u32(b)` || `u32(targetAddr)` || `u32(U)` || `package_salt`.
- For manifest block b = 0, encrypt the exact M-byte signed manifest, including its signature, with offset `targetAddr = 0` and U = M.
- For image block b = i, from 1 to N, encrypt exactly P_i, the U_i included plaintext bytes at A_i. Do not encrypt address gaps or candidate-slot padding.
- Use AES-256-GCM with K_pkg, the constructed nonce and AAD to produce U ciphertext bytes and a 16-byte tag.
- Repeat package_salt in every encrypted block, place tag and ciphertext at the offsets in [section 3](#3-uf2-derived-transport-profile), then zero-pad the stored content.

AAD is exactly 68 bytes: the 23-byte domain and its zero terminator, seven little-endian u32 fields, and the exact 16-byte salt. The clear salt is both KDF input and authenticated context. No block requires the manifest to derive its key. Full transport flags bind the explicit type, and targetAddr binds the corresponding image address or manifest offset.

The receiver MUST bound block numbering and apply the type/index, address/offset, U and association checks available from clear headers under [sections 4](#4-package-association) and [5](#5-package-layout) before deriving a key or decrypting. Checks requiring the signed manifest follow its authenticated decryption. It MUST use the actual global block number, not a zero-based staging-slot or restarted per-type index. AAD binds the salt, target family, explicit block type, index and listed transport claims, not one unique signed manifest; exact coverage and final region verification bind the image to the signed table. Earlier `SUF2-CHUNK-AEAD`, `SUF2-BLOCK-AEAD`, `SUF2-MAPPED-BLOCK-AEAD` and `SUF2-REGION-BLOCK-AEAD` domains MUST NOT replace this domain.

The receiver MUST verify the block's tag before writing its decrypted bytes to candidate storage, parsing a decrypted manifest, or exposing plaintext outside the bounded decryption buffer. Library output before tag verification is untrusted and MUST NOT be released.

A valid GCM tag does not replace signing authorization: a holder of K_master can derive package keys and produce tags. Only verified manifest authorization, exact coverage and all signed region digest comparisons authorize the complete image. Signed-only chunks likewise remain provisional until these final checks; they have no individual data signature.

**Freshness and reuse.** A package_salt MUST NOT be reused for a new encryption run under the same actual K_master, across all producers. Producers MUST NOT accept user-supplied salts or nonces. They MUST encrypt each selected block number only once in a run. On an encryption failure, discard that run and start with a fresh salt; do not reuse its key/nonce pairs. An exact copy or retransmission of already-created blocks needs no new salt and no new encryption. Changing content, a signature, encryption coverage, chunking, a key label or any authenticated header requires a new salt and re-encryption of every encrypted block, even if the signed manifest can be reused.

Random salts make coordination probabilistic, not infallible: for q independent runs under one master key, salt-collision probability is approximately `q x (q - 1) / 2^129` while small. For example, 2^32 runs give a probability of about 2^-65. A repeated salt would repeat K_pkg and can repeat nonces, so CSPRNG quality, master-key protection and fleet-scale risk assessment remain necessary. A receiver cannot establish that a producer generated a fresh salt; the salt is not replay prevention or proof of a unique signed image.

**Usage limits.** K_master is HKDF input, not the AES-GCM key. The previous shared 2^32 random-IV encryption-invocation ledger across producers is no longer a requirement of this profile. Each K_pkg uses only deterministic 96-bit nonces with distinct 32-bit block numbers, within the bounded numBlocks of one run; counters MUST NOT wrap. [NIST SP 800-38D sections 8.2.1 and 8.3](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf) distinguish this deterministic construction from the random-IV blanket limit. Per-derived-key uniqueness, GCM data/forgery limits and aggregate salt-collision risk still apply; this is not an unlimited-use claim.

For example, a 1 MiB image with 256-byte chunks uses one fresh salt and one K_pkg for 4,096 encrypted image blocks, or 4,097 blocks if the manifest is encrypted too. Image nonce indices are 1 ... 4,096, with zero reserved for the manifest. A new encryption run uses a fresh salt rather than reserving entries in a shared block-invocation ledger. Distributing the already-created package to many devices requires no additional encryption.

### 7.3 Producer sequence

1. Preserve included addresses and bytes, reject overlaps, merge adjacent included bytes and reject more than four maximal regions or the target's documented R_max. Choose valid transport chunks. Start with an exact M-byte zeroed manifest and write R, the four-byte magic, canonical product and creator names, creation timestamp, validated security_version, target familyID and signing-key identifier. Validate the familyID input as u32 without truncation or wraparound and use that same value in every outer header; never relabel another family's signed manifest.
2. Write each region start and length, hash its exact plaintext under section 7.1 and write its digest. Omit unused entries.
3. Sign the manifest and normalize the signature to low-S.
4. Choose the encryption mode for each block. Common producer options are **none** (all blocks plaintext), **firmware only** (plaintext manifest, every image block encrypted), and **all blocks** (manifest and every image block encrypted). Selective mixtures MAY also be produced, subject to receiver policy.
5. Assign zero to the manifest and 1 ... N to image chunks in address order. If any block is encrypted, select a provisioned nonzero master-key ID, generate one fresh package salt and derive K_pkg. Emit the manifest with explicit manifest flags, blockNo zero, the target MCU family ID, offset zero and U = M; encrypt it with nonce index zero if selected.
6. For each canonical image chunk i, set image flags, `blockNo = i`, `targetAddr = A_i` and U = U_i. Carry the same target family ID and that block's key selection; encrypt once with K_pkg and nonce index i if selected, otherwise zero the key identifier, salt and tag and carry plaintext.
7. Write canonical block numbering, useful lengths, declared payload sizes and zero padding. Do not interleave different updates in one receiver session.

## 8. Receiver behavior

### 8.1 Sector classification and block processing

1. If any outer block magic differs from [section 3](#3-uf2-derived-transport-profile), ignore the sector. This includes standard UF2's first magic, `0x0A324655`, even when the block carries the expected target MCU family ID.
2. If `familyID present` is clear or the family ID differs from the protected local target family ID, ignore the block. It is not input for this target and MUST NOT start, change or fail a session.
3. For a recognized SUF2 block, apply the session-state rules in [section 8.2](#82-sessions) first. Once collection is closed, incoming blocks MUST NOT change the retained package, candidate or verification result.
4. With no session or while collecting, check the transport structure, local bounds and session association. A failure enters Failed and reports its cause.

A receiver MUST NOT fall back to accepting plain UF2 as authorized firmware.

**Buffering.** Before keeping a block in an untrusted package buffer, the receiver MUST check its transport layout, explicit type/index agreement, count, address/offset, useful length, padding, local buffer bounds and session association. Manifest blocks require index/offset zero and an allowed U within M_max; images require indices 1 ... N and image bounds. It does not need to decrypt the block or have a verified manifest. Buffering MUST NOT modify an eligible application, the trusted loader, keys, policy or installed-manifest storage.

**Storing plaintext.** Before storing an image chunk's plaintext, the receiver MUST:

1. Check its transport fields, useful address range, known map ordering and chosen candidate mapping against protected local address policy and fixed included-byte, chunk, metadata and storage limits, using checked arithmetic. If a verified manifest is available, require the chunk to lie wholly within one signed region before writing it. Reject any already observable coverage conflict. Buffered input is checked again when processed; having been received earlier does not make it trusted.
2. Apply the local encryption policy ([section 9.3](#93-encryption-policy)). For an encrypted chunk, reject key ID zero, require exact key-ID/salt association and use the session's cached K_pkg, deriving it only on first encrypted processing as in [section 7.2](#72-independent-block-encryption), then verify/decrypt. For a plaintext chunk, require a zero key identifier, salt and tag without key derivation or cache changes.
3. Make sure the chosen destination is not boot-eligible while it is being modified ([section 8.3](#83-storage-and-recovery-choices)).
4. Write the useful plaintext bytes to the locally chosen candidate storage and associate `(A_i, U_i)` with image index i. A simple staging layout uses protected slot stride S and offset S x (i - 1), after validating 1 <= i <= N and U_i <= C <= S. It reserves S x N bytes and works before manifest arrival without a separate index-to-slot association. Full-size support requires C = 432 and S at least 432; larger strides may serve alignment. Slots of 256 bytes require a local image-chunk limit no greater than 256. Direct installation uses validated A_i, not a common-base formula. Only U_i bytes are image data. Handle erase/program alignment without corrupting earlier chunks, gaps or protected state.

**Timing.** Image blocks MAY be processed before manifest block zero arrives, after manifest verification, or after full collection. A fixed manifest index does not require manifest-first delivery. Acceptance in any arrival order ([section 5](#5-package-layout)) does not require immediate processing.

**Manifest checks.** A receiver MAY defer manifest verification until [section 9.1](#91-candidate-verification-and-commit), but MUST complete it before copying a candidate as authorized firmware or committing eligibility. Earlier plaintext writes do not exempt it from any check.

Before parsing or retaining a processed manifest, apply the block's local encryption policy, authenticate and decrypt encrypted content under [section 7.2](#72-independent-block-encryption), and retain only the exact plaintext signed manifest in the provisional manifest buffer. A failed tag MUST NOT reach manifest parsing. A buffer-first receiver MAY retain the original encrypted block until processing, subject to the same checks.

### 8.2 Sessions

Use fixed local included-byte/block/map/storage limits, checked arithmetic and completeness tracking for the manifest and every image chunk. `numBlocks` MUST be at least 2 and no greater than the local block limit; `blockNo` MUST be less than `numBlocks`. Retain enough bounded address/length and conflict metadata to validate the complete map and earlier chunks. A sparse numerical address span MUST NOT determine buffer size or completeness.

The following are logical states, not required API or implementation names. Track receipt separately from processing: a buffered block can be received without its chunk having been decrypted or written.

| State | Event | Action |
| --- | --- | --- |
| No session | First SUF2 block fails an applicable check | Enter Failed without writing its candidate bytes |
| No session | First block passes transport checks | Start Collecting one update with its target family and count; establish a master-key identifier and salt only if this block is encrypted; buffer or process the block |
| Collecting | New matching block | Buffer or process it; mark received only after successful retention; mark a chunk processed only after its checks and plaintext storage succeed |
| Collecting | Manifest content is processed | Authenticate/decrypt if encrypted, check bounded M/R consistency and index/offset zero, and retain the sole manifest; signature and region-policy checks may be deferred to section 9.1, but must pass with exact coverage/all region digests before authorization |
| Collecting | Manifest at a nonzero index or image at zero | Enter Failed before retention/decryption or candidate writes, even if content equals an earlier block |
| Collecting | Identical duplicate | Accept without rewriting flash or changing completeness |
| Collecting | Failed check, conflicting duplicate, different session fields, or storage failure | Enter Failed; never silently switch packages |
| Collecting | Manifest and all image blocks received | Close collection and enter Collected; the package is not yet authorized |
| Collected | Begin final processing | Enter Verifying; process buffered blocks and perform [section 9.1](#91-candidate-verification-and-commit) |
| Verifying | All required checks and durable commit succeed | Enter Committed |
| Collected / Verifying | Retained-input, cryptographic, policy, storage or commit failure | Enter Failed; do not authorize the candidate |
| Collected / Verifying / Committed | Identical incoming block | Ignore without changing retained input, candidate or completeness |
| Collected / Verifying / Committed | Any other incoming SUF2 block, including malformed input | Report and drop without changing state or interrupting local processing |
| Failed | Any incoming SUF2 block | Report and drop until local reset |

Duplicate identity covers the complete original 512-byte block, including package salt, tag and padding, not just its decrypted content.

A receiver MAY compare retained original blocks, use a SHA-256 fingerprint per block, or use the conditional authenticated plaintext-readback method below. It MAY combine these methods, but each comparison MUST preserve complete original-block identity. Discarding ciphertext does not remove this requirement.

A GCM tag alone MUST NOT replace full-block conflict detection. An altered ciphertext can retain the original tag and must not be accepted as an identical duplicate without checking the changed block. Even successful GCM verification does not bind `payloadSize`, so distinct valid original blocks may have the same tag. A master-key holder can also construct different authenticated ciphertext with equal tags; GCM tags are not collision-resistant full-block fingerprints.

**Authenticated plaintext readback (optional).** A receiver MAY avoid retaining original bytes or fingerprints for an already-processed block only when it preserves that block's exact original plaintext, original descriptors and comparison context unchanged and readable. The original block MUST have passed transport and association checks and successful content processing, including GCM verification if encrypted. This does not authorize the image before final manifest, coverage and region-digest checks.

For a repeated index, the receiver MUST:

1. Validate the complete framing and canonical placeholders/padding under [section 3](#3-uf2-derived-transport-profile). Match the original family, count, index, address/offset, useful length, full transport flags, `payloadSize`, master-key ID and salt using retained original descriptors and session context, with canonical zero placeholders for an originally plaintext block rather than the session's encrypted selection. Fixed magic and outer flags must also remain valid. Matching useful plaintext alone is insufficient.
2. For an encrypted duplicate, verify its GCM tag again with the session's cached K_pkg and the matching original nonce/AAD context before comparing plaintext. Do not derive another package key, release unverified plaintext or rewrite candidate storage. For a plaintext duplicate, enforce the canonical zero key/salt/tag without lookup or derivation.
3. Compare exactly the original U useful bytes against the unchanged original plaintext read through the validated candidate mapping, never a destination selected by the repeated header. For manifest zero, compare the exact retained serialized manifest, including its signature, not parsed or re-encoded fields. If platform storage is encrypted, read its unchanged decrypted view under [section 8.3](#83-storage-and-recovery-choices).
4. Classify the input as identical only when all context and useful bytes match; otherwise apply the session-state rules for failed checks or non-identical input. Duplicate handling MUST NOT rewrite bytes, replace descriptors or advance receipt/processing completeness.

For fixed K_pkg, nonce, AAD and plaintext, both GCM ciphertext and its full tag are uniquely determined. Successful verification of both the original and repeated encrypted block, equal context and equal plaintext therefore establish equal ciphertext/tag. Canonical framing and zero padding complete equality of all 512 original bytes. Different authenticated ciphertexts with equal tags decrypt to different plaintext and fail readback comparison; a changed valid `payloadSize` fails the original-context comparison.

This method MUST NOT force processing of an unprocessed buffered block. Until successful processing, compare retained originals or fingerprints. Preserve usable original comparison evidence for as long as the session classifies duplicates, including after collection closes. If storage reuse, changed decryption views or discarded key/context would break readback's conditions, retain originals or fingerprints before losing that evidence, or refuse the change. Do not silently accept a duplicate or create replacement evidence from already-changed candidate bytes. A receiver unable to maintain these conditions MUST use original-byte comparison or fingerprints instead.

Storage or read failures MUST be reported, not treated as duplicates. During collection or verification, these failures fail the session. After Committed, they MUST NOT mutate the committed image or bypass its boot checks.

For sizing examples, see [section 8.4](#84-resource-estimates-informative).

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

**Platform storage encryption.** The platform MAY store the candidate, installed image and retained signed manifest encrypted using its own mechanism, such as inline/XIP decryption hardware or device-encrypted internal flash. This is independent of SUF2 transit encryption and does not change any signed address, region length, plaintext digest or manifest byte.

Candidate and destination verification MUST read the plaintext view of actual stored content. Boot verification MUST hash the decrypted view of every included region, with executable bytes matching what will actually execute at the authenticated addresses, not the stored ciphertext or a separate pre-storage input copy. The retained manifest MUST be recoverable as its exact M-byte serialized plaintext for bounded parsing and signature verification. The platform MUST ensure execution uses the same verified plaintext view and protect the storage mapping and decryption configuration against exposing unchecked bytes.

At-rest keys, algorithms, storage encodings and decryption mechanisms are outside the SUF2 profile. Before committing eligibility, the platform MUST durably store the image, retained manifest, destination association and any platform state needed to recover their verified plaintext views. Failure to obtain those views, including decryption or read failure, MUST be reported and prevent candidate authorization or application boot; boot failure enters trusted recovery.

Package metadata cannot select or weaken this policy. Retained eligibility records, manifests, image maps, journals and slot selection are not trusted merely because a transfer began.

**Retained region table and storage mapping.** The exact signed manifest already contains every region start, length and digest. Boot verification at final target addresses MUST use that table and needs no separate transport chunk map. The platform MUST durably associate the manifest with its verified installed destination and preserve its exact M bytes. Reception and chunk-slot staging may still require `(A_i, U_i)` descriptors, for example an 8 x N byte array indexed by i - 1 with no manifest entry or separate index-to-slot association. Such a local storage map is not signing authorization. Validate its bounds and preserve authenticated target addresses before hashing or copying. If installation recovery reuses a staged candidate after reset, any necessary candidate-storage mapping must also be durable and revalidated; it may be discarded after verified installation when final-address reads no longer need it.

**Installation recovery.** Once reception and candidate verification ([section 9.1](#91-candidate-verification-and-commit), steps 1-3) have completed, the platform MAY recover an interrupted copy or commit without retransmission. After reset, it MUST repeat the manifest, policy, signature and complete stored-image checks in [section 9.2](#92-boot-verification) on the candidate, validate recovery-state fields and preserve the verified source through copying. Recovery need not reconstruct transport blocks or reception completeness; final destination verification and durable commit still follow [section 9.1](#91-candidate-verification-and-commit), steps 4-5. A journal can locate work, but cannot authorize firmware. If no complete candidate can be re-authenticated, recovery requires a fresh transfer.

### 8.4 Resource estimates (informative)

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
| Additional packed duplicate context for every processed block, if authenticated readback is used | 257 bytes | 4,097 bytes |

For the current profile, a readback receiver can pack `payloadSize / 4` into seven bits (at most 119) and the encryption bit into the eighth bit; block type follows the fixed index. This is one additional byte per global block when original image address/length descriptors, exact manifest length and session family/count/key/salt context are already retained. It is an implementation example, not another wire field. Completeness/processing tracking, stable readable plaintext, crypto contexts and any evidence needed for unprocessed blocks remain separate costs.

These are separate costs, not a mandatory RAM allocation. Plaintext lengths do not include platform-specific storage-encryption overhead or decryption state; integrations must account for those separately. Buffered receivers can compare retained original blocks instead of storing a second fingerprint array. Incremental receivers can keep conflict metadata in suitable storage rather than RAM. Account for separate processing progress if receipt and processing are deferred, and for storage alignment and endurance. Implementation sizing guidance is in [design guidelines section 9](../implementers/design-guidelines.md#9-resource-planning).

## 9. Final and boot verification

### 9.1 Candidate verification and commit

After the manifest and all image blocks have been received, the receiver MUST finish any deferred processing and verification:

1. Require manifest type at zero and image type at every index 1 ... N, with complete receipt. Process a buffered manifest under [section 8.1](#81-sector-classification-and-block-processing), including policy and GCM verification before parsing if encrypted. Check or recheck bounded M/R consistency against protected M_max/R_max, both name encodings, signature and protected product/region policy, including any configured expected starts or length constraints. Require signed familyID to match every collected block and the protected target family. Apply any separately defined security_version policy only after signature verification. Validate the complete reception map against the signed regions, exact per-region coverage and transport completeness. Metadata labels or matching total byte counts alone cannot authorize reception.
2. Process any buffered image blocks under [section 8.1](#81-sector-classification-and-block-processing).
3. Once every chunk is processed, freeze the candidate and any local storage map. Recompute each section 7.1 region digest from the plaintext view of its actual stored content, using a validated candidate mapping and platform decryption if needed. Read exactly each L_j included bytes, never gaps or unused staging-slot tails, and compare with D_j. Every region must pass.
4. If copying to another destination, re-verify the source immediately before destructive copying, preserve it through the copy and perform the same manifest, policy, signature and image-hash checks on the destination.
5. Durably preserve the exact M-byte signed manifest, including its region table, in a recoverable plaintext view under [section 8.3](#83-storage-and-recovery-choices), together with its association with the verified destination, then commit boot eligibility as the final durable step.

**Commit invariant:** boot eligibility MUST NOT become durable until all included verified region bytes and the exact signed manifest containing their region table are durably stored and associated with that destination. This requirement applies across power loss and all included regions; the platform chooses the record layout and commit mechanism.

The final destination MUST pass verification before commit, regardless of processing strategy. An arrival-order hash or a hash of an input buffer alone does not verify bytes subsequently written elsewhere.

The candidate's verified plaintext bytes, the exact verified manifest and any required local storage mapping MUST remain unchanged between verification and commit/use. Platform storage encryption MUST preserve that verified plaintext view. The receiver may retain or discard transit ciphertext after processing, provided the duplicate-detection rules remain satisfied.

On failure, do not commit, execute or export the candidate as authorized firmware. Failed encryption MUST NOT fall back to signed-only processing.

### 9.2 Boot verification

Retain the exact M-byte signed manifest in a recoverable plaintext view at a platform-defined location associated with the installed regions. Its physical storage MAY be encrypted under [section 8.3](#83-storage-and-recovery-choices). Before every application start:

1. Obtain the bounded plaintext view of the retained manifest, using platform decryption if needed. Require its plaintext length to belong to the permitted set within protected M_max before parsing. Require 1 <= R <= R_max and M = 120 + 40 x R before calculating table/signature offsets. Check magic, both name encodings and the sorted, maximal, nonempty region table.
2. Require the retained signed familyID to match protected local target-family configuration, and check the product name, derived included length and every signed region against protected local boot policy, including configured expected starts and length constraints. Validate each read range using wider arithmetic. Creator and timestamp are informational only.
3. Select the provisioned signing key and verify the signature, including low-S ranges. Only then apply any separately defined platform security_version policy; no rollback enforcement is required by this profile.
4. Recompute each section 7.1 digest from exactly L_j installed bytes in the plaintext view at S_j, using platform decryption if needed, excluding gaps and padding, and compare with its signed D_j. Executable bytes MUST match the view used for execution. A digest of stored ciphertext MUST NOT substitute for this check. All regions must pass.

If any check fails, do not start the application; enter trusted recovery. No SUF2 transit ciphertext, transport flags, master-key identifier, K_master, K_pkg, package salt, nonce, GCM tag or reception chunk map is required for boot verification. Platform-managed at-rest keys or decryption state MAY be needed to obtain the plaintext views; SUF2 does not define them. The signed manifest's region table is mandatory; never replace it with an unverified local table. Transport-encryption information is not retained in the signed manifest; the section 9.3 encryption policy applies only to package reception.

Keep checked bytes unchanged until execution; see [trust-chain.md](../reference/trust-chain.md#2-requirements-for-a-verified-boot-claim).

### 9.3 Encryption policy

A producer can build signed-only, firmware-only encrypted, fully encrypted or selectively mixed packages from the same plaintext signed manifest. The producer chooses block encryption; the receiver independently decides whether those choices satisfy protected local policy. Typical receiver choices are:

- **Optional encryption:** accept any mixture of plaintext and encrypted blocks, including a plaintext image with an encrypted manifest. Every encrypted block must pass GCM verification; every image still requires signature and final-digest verification.
- **Firmware encryption required:** reject every plaintext image block before candidate writes, including blocks that arrive before the manifest. The manifest MAY be plaintext or encrypted.
- **All-block encryption required:** require encrypted content in the manifest-typed block and every image-typed block, independent of global indices. Reject a plaintext manifest before parsing it and plaintext image blocks before candidate writes.
- **Plaintext transport only:** accept signed-only packages and reject encrypted blocks, even if an AES key is provisioned. A device with no AES key also cannot accept encrypted blocks.

A receiver MAY reject policy-incompatible blocks before buffering. When policy is enforced during deferred processing instead, no incompatible plaintext may be released, parsed as a manifest or written to candidate storage. Track the required encryption coverage for the manifest and all image blocks; the presence of one encrypted block MUST NOT satisfy a policy requiring encryption of others.

This policy MUST be held in protected local configuration. Package fields and producer settings cannot select or relax it.

The signature authorizes the plaintext image, not how it was transported. Anyone holding plaintext and the signed manifest can repackage individual blocks or the complete package without encryption, so only the receiver's local policy can refuse that mode. Signing remains mandatory for every producer option; partial encryption does not make plaintext portions confidential.

## 10. Installation (informative)

For the required storage and recovery outcomes, see [section 8.3](#83-storage-and-recovery-choices). For practical flash-layout and resource choices, see [design-guidelines.md](../implementers/design-guidelines.md).

## 11. Releases and compatibility

The package has no independent numeric format-version field. The published SUF2 release identifies its exact wire contract, fixed algorithms, magic values and domain prefixes.

Before publication, release documentation MUST identify the matching producer and receiver implementations. After publication, an incompatible contract change MUST belong to a new release and define unambiguous on-wire discrimination, with matching domain separation where cryptographic constructions change.

The typed derived-key region-table draft requires first magic `0x32465553` (`SUF2`), target MCU family IDs, a 44-byte transport header with a 16-byte salt field and flags 8/9 for images or 10/11 for manifests. Type must agree with manifest index zero and image indices 1 ... N; manifest targetAddr is byte offset zero. The 56-byte signed header includes security_version and familyID, M = 120 + 40 x R, and receivers use protected R_max/M_max bounds rather than an exact count. Signing domain `SUF2-REGION-MANIFEST`, HKDF info `SUF2-PACKAGE-AEAD-v1` and GCM domain `SUF2-PACKAGE-BLOCK-AEAD` remain fixed. Full flags bind type in AAD; region digests are raw plaintext SHA-256.

Earlier contiguous, mapped-image and untyped region contracts are not interchangeable. They may use opaque product IDs, different key widths/header sizes, `SUF2MFST` or `SUF2MAP1` manifests, signed N and descriptor-stream hashing. The direct-key region draft used a 40-byte header, 436-byte maximum, flags 4/5, transmitted random nonces and `SUF2-REGION-BLOCK-AEAD`. The subsequent untyped HKDF draft used flags 6/7 and implicitly assigned the manifest to index zero. Receivers of this typed contract reject all earlier flags 0/1, 2/3, 4/5 and 6/7 before candidate writes. Conversely, exact flag checks in the untyped HKDF draft reject these typed values before writes. Standard UF2 first magic is ignored. This remains an unfrozen documentation-only revision, not a claim of published compatibility.

Migration from current prototypes changes signing and boot verification as well as manifest layout, and requires matching producers/receivers and rebuilt signed region manifests. Migration from the direct-key region draft additionally requires dedicated master-key provisioning and HKDF. Earlier unpublished region proposals, including 48/52-byte headers and arbitrary manifest indices, are not compatible packages: adding security_version or signed familyID requires new signing, and this profile rejects nonzero manifest positions and encrypted key ID zero. Retaining typed flag values in this unfrozen documentation revision is not a published compatibility guarantee or a substitute for future per-block discrimination. Any changed encrypted transport requires a fresh salt and re-encryption of every encrypted block. Changing only a parser or renaming a key is insufficient.

Future incompatible contracts MUST be distinguishable in every block before a receiver of this contract writes candidate plaintext. A different first magic value is one way to do this: old receivers then ignore those blocks ([section 8.1](#81-sector-classification-and-block-processing)). The family ID identifies the MCU and MUST NOT be repurposed as a format-version discriminator. Changing only the manifest magic is not enough, because image blocks may arrive first. A release name alone cannot distinguish incoming bytes.

A block carrying this contract's magic and expected target family ID but a layout or value this contract does not define is rejected, not ignored. Receivers MUST NOT infer a release, negotiate weaker checks or silently reinterpret incompatible layouts. Reserved bytes are not a substitute version or extension mechanism.

## 12. Explicit non-features

Anti-rollback enforcement or protected monotonic-counter management, timestamps as authorization, extensible tags, compression, independently versioned components or multi-package transactions, bootloader self-update, resuming an interrupted reception, public-key recipient wrapping, key distribution and SUF2-defined encryption at rest. Platform-managed encrypted storage is permitted under [section 8.3](#83-storage-and-recovery-choices), but its keys and mechanisms are not specified here. The signed security_version field is present, but does not itself enforce rollback protection. Multiple address regions in one authenticated image are permitted; they share one authorization and commit decision.

## 13. Open items

This remains a design proposal, not a security-reviewed or hardware-validated format. Review the changed layout and block construction independently before freezing a release.

**Prototype support:** all current packers and firmware receivers use the standard UF2 first magic `0x0A324655`, not this draft's `SUF2` magic. They still use the former fixed SUF2 family ID `0x1E0424ED`, a package identifier and 68-byte transport header. Their signing-key IDs are 16-byte public-key hash prefixes; AES IDs in existing bundles and receivers are opaque 16-byte labels. Their earlier transport contract fixes `payloadSize` at 476 and limits image chunks to 256 bytes; unsigned integer key IDs, target MCU family IDs, the 44-byte header, normal 300-byte image declaration, variable image chunks up to 432 bytes and variable declared lengths are draft requirements only. No current packer or firmware receiver implements the new region manifest, exact-coverage rules, typed flags 8/9/10/11, HKDF package keys, implicit nonces or per-region boot verification. Python and .NET packers emit contiguous signed-only packages using flags 0. Portable firmware still implements contiguous flags 0/1, one package-wide encryption mode, a plaintext `SUF2MFST` manifest, and image-only `SUF2-CHUNK-AEAD` with chunk index k when keys and a supporting port are provisioned. It rejects flags 2/3, 4/5, 6/7 and 8/9/10/11 in recognized earlier-framing blocks and cannot receive encrypted manifests.

Current tools and receivers still use opaque 16-byte product IDs, supplied as 32 hexadecimal digits to the packers. They do not implement the 12-byte product name, timestamp/creator metadata, signed security_version/familyID, variable M or signed region-table verification. Their existing 256-byte manifests and boot checks remain unchanged. No implementation has migrated to this contract.

The browser dashboard preserves previous flags 0 for **None**, and experimentally emits earlier per-block flags 2/3 for **Firmware only** and **All blocks**, including encrypted manifests. It uses direct AES keys and random transmitted nonces, rejects repeats within a package, but does not enforce the older random-IV construction's shared lifetime accounting. It has not migrated to dedicated K_master provisioning, fresh package salts, HKDF or implicit block-number nonces. Removing the old ledger requirement from this new construction does not make existing encrypted output conformant or cure its random-IV limitations. See the [dashboard limits](../../host/direct/README.md#random-nonce-limitation).

Existing tests establish selected producer, transport and previous-receiver behaviors, not full conformance to this revision or hardware assurance.

All current host tools normalize to a contiguous image. Explicit HEX gap filling in the dashboard creates included filler bytes; it is not sparse region-table support. This documentation-only revision does not change parsers, emitted packages or installed loaders. Repackaging and migration require matching producers, receivers and durable region-manifest association.

| Task | Notes |
| --- | --- |
| Region-table migration | Migrate all packers and receivers to typed flags 8/9/10/11, manifest zero/images 1 ... N, signed security_version/familyID, bounded variable R, role-specific storage/offset checks, the 44-byte header, exact coverage and per-region final/boot verification |
| Integer key-ID provisioning | Define matching producer/device signing and dedicated master-key ID maps; reject zero signing/encryption selections, unknown IDs and ambiguous mappings |
| Encrypted producers | Implement HKDF, fresh CSPRNG package salts, one encryption per block number and new-run retry rules; assess salt-collision risk instead of substituting a local counter for the old direct-key ledger |
| Conformance coverage | Implement and report the remaining revised catalogue cases for each supported strategy |
| Test vectors | Publish one-to-four-region images in every encryption mode; include raw region digests, variable M, metadata, manifest GCM, changed-region attacks and reordered reception |
| Resource costs | Measure reception/candidate-map limits, manifest retention, duplicate fingerprints, per-region boot hashing, flash alignment and short-region overhead |
| Storage integrations | Demonstrate sparse candidate mapping, preservation of excluded bytes and interruption-safe map/image/manifest commit; separately authorize any special configuration regions |
| Release compatibility | Bind the first published contract to its release and matching implementations |

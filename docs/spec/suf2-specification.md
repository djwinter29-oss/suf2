# SUF2 specification

SUF2 (Secured UF2) keeps UF2's file-copy update workflow and adds signed firmware metadata. A package contains a manifest and addressed image blocks. Image chunks carry 1 to 432 useful bytes; 256 bytes is recommended. Blocks may arrive in any order.

The manifest authorizes the firmware's product, target family and address regions. The receiver may store candidate data as it arrives, but the image becomes bootable only after its signature, local policy, exact coverage and plaintext SHA-256 region digests pass. The loader checks the installed firmware again before every application start.

**This is a SUF2 file-format specification, not a bootloader architecture specification.** It defines the file's meaning and the validation outcomes needed to use it as authorized firmware. Implementations choose their delivery transport, buffering, scheduling, storage and software architecture. The platform supplies the trusted boot path and enforces the checks.

> **Draft:** this contract is not frozen or an assurance claim. Runnable prototypes use earlier contracts; see [section 13](#13-open-items).

### Reading guide

| If you are... | Start here |
| --- | --- |
| Learning what SUF2 provides | [Scope and design choices](#1-scope) |
| Building a file producer | [Transport](#3-uf2-derived-transport-profile), [image layout](#5-package-layout), [manifest](#6-manifest) and [cryptography](#7-cryptographic-construction) |
| Designing a receiver | [Validation](#8-receiver-behavior) and [final/boot verification](#9-final-and-boot-verification) |
| Planning a board integration | [Implementation choices](#12-implementation-choices-informative), [storage](#83-storage-and-recovery-choices) and [resource examples](#84-resource-estimates-informative) |
| Checking compatibility or project status | [Compatibility rules](#11-releases-and-compatibility) and [open items](#13-open-items) |

### Contents

1. [Scope](#1-scope)
2. [Conventions](#2-conventions)
3. [UF2-derived transport profile](#3-uf2-derived-transport-profile)
4. [Package association](#4-package-association)
5. [Package layout](#5-package-layout)
6. [Manifest](#6-manifest)
7. [Cryptographic construction](#7-cryptographic-construction)
8. [Receiver behavior](#8-receiver-behavior)
9. [Final and boot verification](#9-final-and-boot-verification)
10. [Installation guidance](#10-installation-informative)
11. [Releases and compatibility](#11-releases-and-compatibility)
12. [Explicit non-features](#12-explicit-non-features)
13. [Open items](#13-open-items)

```mermaid
flowchart TB
    subgraph file["SUF2 file: F + N blocks of 512 bytes, any arrival order"]
        direction LR
        mf["F manifest fragments: any global indices"] ~~~ im["N image chunks: remaining global indices"]
    end
    subgraph block["Every SUF2 block"]
        direction LR
        h["UF2-derived header: 32 bytes"] ~~~ p["Transport header: 44 bytes"] ~~~ c["Manifest or image: U bytes"] ~~~ r["Zero padding: 432 - U bytes"] ~~~ e["End magic: 4 bytes"]
    end
    file --> block
```

## 1. Scope

This document defines the wire format, cryptographic construction and required validation outcomes. Optional AES-256-GCM protects selected block content in transit, including the manifest. Region digests always cover the plaintext image.

The platform MAY independently encrypt stored firmware and its retained manifest under [section 8.3](#83-storage-and-recovery-choices). At-rest keys and mechanisms are outside SUF2. Protected receiver policy determines which transit-encryption modes are accepted ([section 9.3](#93-encryption-policy)).

The signed security_version can support separately defined platform rollback policy. SUF2 does not supply rollback enforcement, key distribution or resumed reception.

Receivers MAY buffer the complete package, stage encrypted blocks, process chunks incrementally, or combine these approaches. Arrival order does not require processing order. Destinations may be plaintext staging, an inactive application slot, or an application area overwritten under a local recovery policy.

Whatever architecture is chosen, receivers MUST enforce local bounds and authenticate encrypted blocks before releasing their plaintext. The manifest, protected policy, exact received coverage and installed region digests MUST pass before boot eligibility is committed. The retained manifest and installed image MUST be verified on every boot.

Platform responsibilities, including protection of the loader, keys and policy, are defined in [trust-chain.md](../reference/trust-chain.md). Storage and interruption requirements are in [section 8.3](#83-storage-and-recovery-choices).

For the security rationale, see [security-design.md](../security/security-design.md). For choosing a receiver strategy, see [design-guidelines.md](../implementers/design-guidelines.md).

### 1.1 Design considerations (informative)

1. **Independent block interpretation.** Filesystem writes may arrive out of order or repeat a sector. Each block therefore carries the information needed to parse and, if encrypted, authenticate its content without the manifest arriving first. This independence does not authorize the image; final verification still needs the complete signed image.

2. **Simplicity before packing efficiency.** SUF2 inherits UF2's sector-sized layout and address convention. For the primary USB-update use case, predictable parsing is more important than minimizing padding. Actual update speed still depends on flash, cryptography and the transport implementation. Other transports may make different trade-offs.

3. **Storage-constrained receivers.** Some boards have neither RAM nor spare flash for a complete update. They may process one complete block at a time and write its useful plaintext after the required block checks. Those writes remain provisional. If the update overwrites the old application, independent recovery must remain available. [Section 8](#8-receiver-behavior) defines the checks; it does not require immediate processing.

### 1.2 Implementation choices (informative)

The field encodings and authentication invariants are fixed. The implementation mechanisms are not:

| Fixed by this profile | Chosen by the implementation |
| --- | --- |
| Block/manifest layout, canonical encoding and cryptographic inputs | Delivery transport, APIs, tasks and crypto backend |
| Protected bounds and validation before unsafe reads/writes | Buffer allocation and layout within those bounds |
| Complete image verification before eligibility and on every boot | Buffer-first, staged, incremental or combined processing |
| Safe failure and durable association of image and manifest | Storage mapping, slots, journals and commit records |
| Original-block duplicate identity during collection | Original-byte comparison, fingerprints or qualifying readback |
| One package-key derivation per session processing encrypted content | Software or hardware key storage; see the explicit profile rule in [section 7.2](#72-independent-block-encryption) |

The procedures and state names below describe dependencies and outcomes, not a required code structure. Implementations may combine or schedule steps differently if all required checks and ordering constraints hold. Examples do not mandate a particular storage layout or memory allocator.

## 2. Conventions

Requirement words MUST, MUST NOT, SHOULD and MAY are interpreted according to BCP 14 ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119.html) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174.html)) only when written in uppercase.

Classification precedes validation. Incoming data is ignored in closed states under [section 8.2](#82-sessions); it is not accepted as valid firmware. Format and authentication requirements still apply when collecting or processing retained input.

- `u32` is an unsigned 4-byte little-endian integer, as in UF2.
- `u64` is an unsigned 8-byte little-endian integer.
- `bytes[n]` is a string of n bytes, stored and hashed in the order shown. Magic byte sequences, encoded names, package salts, digests and tags are byte strings; signing and encryption master-key IDs use `u32`. Nonces are constructed locally, not serialized. The signature holds two big-endian integers ([section 7](#7-cryptographic-construction)).
- `x[a..b]` means bytes a to b of `x`, inclusive; `||` means concatenation. Quoted strings represent ASCII bytes without a terminator.
- Reserved fields and flag bits MUST be zero and MUST be rejected if nonzero.
- A receiver MUST reject values not defined by this contract. There is no metadata extension or algorithm-selection mechanism.
- **Ignore:** discard input without an error or session change. This applies to unrelated sectors and all incoming blocks while Collected, Verifying or Committed.
- **Reject:** an applicable format, association, policy, cryptographic or storage check fails; report the cause and fail the uncommitted session.
- **Drop and report:** discard incoming SUF2 input while reporting the existing Failed state, without processing it or changing the candidate. [Section 8.2](#82-sessions) determines the disposition.

Terms:

- **Plaintext image:** the complete set of included bytes at their intended addresses, authorized together by one signed manifest. It need not occupy one continuous address range.
- **Region:** a maximal nonempty run of adjacent included image bytes. A gap separates regions.
- **Region table:** the signed address-ordered list of R entries `(S_j, L_j, D_j)`, for j = 0 ... R - 1: start, nonzero length and plaintext SHA-256 digest.
- **Block number b:** the global transport index from 0 to T - 1, shared by both block types. T = F + N, with F manifest fragments and N image chunks. Either type may occupy any index.
- **Image map:** the reception-time sequence `(b_i, A_i, U_i)`, for image ordinal i = 1 ... N, sorted by global index b_i. Addresses increase in that order. Image ordinals are not nonce indices. The map must cover signed regions exactly, but chunk boundaries are not needed for final-address boot verification.
- **Manifest length M:** exactly `120 + 40 x R` useful bytes, carried by one or more manifest fragments. Fragment offsets refer to this serialized byte sequence.
- **Included length L:** the sum of all signed region lengths. It is derived, not a separate manifest field. Likewise B is the first region's start and N is the transport image-chunk count, not a signed manifest field.
- **Stored content (wire content):** the useful manifest or image bytes carried in a transport block, either plaintext or ciphertext according to its flags. This term does not describe platform-encrypted physical storage. Padding, salt and tag are not content bytes.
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
- **Processed manifest fragment:** a fragment whose applicable block checks, including GCM if encrypted, passed and whose exact plaintext slice was stored successfully. This does not imply that the complete manifest's signature has been verified.
- **Candidate:** the logical plaintext image being collected in staging or an application destination. Its physical storage may be encrypted. It is not bootable until final verification and commit.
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
| 12 | 4 | `targetAddr`: manifest byte offset for manifest blocks; A_i, the intended address of image chunk i |
| 16 | 4 | `payloadSize`: number of payload bytes used in `data`, at most 476 |
| 20 | 4 | `blockNo`: global sequential block number b = 0 ... T - 1, independent of type |
| 24 | 4 | `numBlocks`: total number of blocks in the file, T = F + N |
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

`payloadSize` MUST equal `4 x ceil((44 + U) / 4)`. This is the canonical minimum four-byte-aligned declaration; larger declarations are not permitted. Receivers MUST validate U before this calculation and reject a noncanonical declaration before retaining or processing a block.

Both block types MUST have `1 <= U <= 432`. U is an image-chunk length or a manifest-fragment length, not necessarily the complete manifest length. Apply protected per-role limits and range checks under sections 5 and 6. For either role, U = 1 declares 48 bytes, U = 256 declares 300, and U = 432 declares 476. Useful lengths MAY differ between blocks.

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

One or more manifest-typed blocks carry the exact serialized signed manifest. Each fragment's encryption choice is independent of the other blocks, subject to protected receiver policy. Authenticate every encrypted fragment before using its plaintext. Verify the manifest signature only after complete assembly under [section 6.4](#64-future-manifest-fragmentation-informative).

**Where the manifest is stored is an implementation choice.** Protected local policy selects bounded reception storage and the retained manifest location; package offsets do not select flash destinations. Keep the provisional manifest separate from the installed manifest until verified commit. Boot verification uses the exact M-byte signed manifest, not transport blocks or fragment boundaries. Any retained length record must satisfy protected R_max/M_max and the signed count/length relationship.

For a manifest-typed block, `targetAddr` is its byte offset within that serialized manifest. Validate the offset and U against protected manifest bounds before retention/decryption. Fragments must ultimately cover exactly bytes 0 ... M - 1 without overlaps or gaps. Global index zero has no special role; identical retransmission at an existing index adds no coverage. Offset zero is not an instruction to write to flash address zero.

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

Type is determined only by these flags, not blockNo. Manifest and image blocks share one globally unique sequence. Restarting numbering by type is forbidden: it would repeat deterministic nonces under K_pkg. Index zero may carry either type.

Plaintext blocks (flags 8 or 10) MUST have zero key ID, salt and tag. These are canonical placeholders: receivers MUST NOT look up a master key or derive K_pkg for them.

Encrypted blocks (flags 9 or 11) MUST select a provisioned nonzero master-key ID and carry the package salt and their own tag. Reject encrypted key ID zero without lookup, derivation or plaintext fallback. Every encrypted block in the package uses the same ID/salt; plaintext blocks still carry zeros.

Bit 0 determines encryption subject to those rules. Transport fields are not signed; GCM AAD binds the full typed flags.

## 4. Package association

SUF2 carries no separate signed-image identifier. Salts associate encrypted runs but do not identify a unique signed manifest. A receiver collects one update per session, including blocks received before the manifest. A producer MUST NOT interleave different updates in that session; starting another update requires a local reset under [section 8.2](#82-sessions).

Every collected block MUST have the same target `familyID` and `numBlocks`. The signed familyID must match that family and the protected target before authorization. Transport type and encryption mode MAY differ between blocks.

The first retained encrypted block establishes the session's nonzero master-key ID and exact salt. Every subsequent encrypted block MUST match both before processing. Derive K_pkg once on first encrypted processing under section 7.2. Plaintext zero placeholders cannot establish or change that selection. Track selection presence separately: an all-zero generated salt is valid, not an unset marker.

Track receipt and processing of every block separately. Authenticate each encrypted manifest fragment before assembling its plaintext. Before authorization, verify the complete manifest, reconcile M with R, prove exact manifest coverage and require all N image chunks to cover its regions exactly. F and N are transport counts derived from block types, not signed fields. A conflicting original block at an existing index fails collection; never replace it or reinterpret its type.

Magic values, family matching, counts, matching salts and valid GCM tags do not identify one exact signed image. Different salts or master-key IDs fail encrypted-session association early. Signed-only updates carry no package identifier, and a master-key holder can deliberately create matching-salt mixed content. Conflicting duplicates or counts fail collection immediately; otherwise, data outside or missing from the signed regions MUST fail exact-coverage checks, and substituted region bytes MUST fail their signed digests. Earlier writes remain provisional and may already have affected a destructive-recovery candidate. Salt association does not relax final verification, commit or boot requirements.

Image addresses do not imply a common base by subtracting a chunk offset. The receiver MUST build and validate the reception image map from `targetAddr` and U under section 5, including blocks received before the manifest. The signature authenticates region addresses, lengths and digests; exact chunk coverage and final plaintext hashing bind the received image to that table. The manifest signature alone or a valid GCM tag does not prove that every required image byte was received or stored correctly.

Until the manifest has been checked, these values are only claims. They allow bounded provisional writes at locally chosen offsets, nothing more.

## 5. Package layout

An image contains L included bytes in R nonempty regions. The format imposes no four-region cap. Producers MUST preserve every included byte at its intended address and reject overlaps, even identical ones. They MUST NOT silently rebase, discard regions or fill gaps. Explicitly selected fill creates real included bytes. A target's documented resource limits may restrict the accepted count; report that limit rather than altering the image to fit it.

Producers MUST merge adjacent included bytes into maximal regions, sort regions by increasing address, and divide each region into contiguous chunks of 1 to 432 bytes. Chunks MUST NOT span gaps. Producers SHOULD choose 256-byte chunks where practical for flash handling, but MAY use other lengths, including mixed lengths within one region.

The canonical sequence orders the chosen chunks by address; it does not impose a fixed chunking grid. N is the actual chosen image-chunk count, not a value inferred from L or a signed field. With the recommended 256-byte splitting policy, N is the sum of `ceil(region length / 256)`; other policies can produce different counts and boundaries. Both L and N MUST be nonzero. Re-splitting an unchanged region does not change its digest or signing authorization.

The package contains F >= 1 manifest fragments and N >= 1 image chunks. Number all T = F + N blocks globally from 0 to T - 1, with no gaps or repeated indices. Type does not depend on index. Image blocks, when sorted by global index b_i, define increasing address order; i denotes their image ordinal, not their global index:

| blockNo | targetAddr | Canonical content | Useful bytes |
| --- | --- | --- | --- |
| Any manifest index b | O_b (manifest offset) | Manifest bytes at O_b | U_b, from 1 to 432 |
| Image index b_i, i = 1 ... N | A_i | Image-typed plaintext chunk P_i | U_i, from 1 to 432 |

In every block, `numBlocks` MUST equal T and fit u32 without overflow. Manifest offsets need not increase with global index. In canonical image order (increasing global indices after excluding all manifest fragments):

- Every U_i MUST be from 1 to 432.
- A_1 MUST equal S_0, the first signed region's start.
- For each consecutive pair, A_(i+1) MUST be at least A_i + U_i. Smaller values are overlapping or out of order and MUST be rejected.
- If A_(i+1) equals A_i + U_i, the chunks are adjacent and MAY have different lengths. A chunk shorter than 256 bytes MAY be followed immediately by another chunk.
- If A_(i+1) is greater than A_i + U_i, the gap is permitted, including after a short non-final chunk. Its bytes are absent from the package and digest.
- Every chunk MUST lie entirely within one signed region. Chunks MUST NOT span a gap, omit signed bytes or carry bytes outside the signed regions.
- Within each region, the first chunk MUST start at S_j, consecutive chunks MUST meet without gaps or overlaps, and the last chunk MUST end exactly at S_j + L_j. The sum of all U_i MUST equal the derived included length L.
- All global indices 0 ... T - 1 MUST be received and every block successfully processed. Require at least one block of each type, exact manifest coverage and exact image-region coverage. A digest over pre-existing bytes cannot substitute for missing reception.

All content after U MUST be zero. Padding is excluded from region digests and GCM input and MUST be checked before processing a block. Any ordering, overlap or canonicality conflict observable in retained descriptors MUST be rejected; checks requiring missing descriptors or the manifest MUST finish before authorization.

Address calculations MUST NOT wrap: each A_i and last useful address A_i + U_i - 1 MUST fit u32. Use checked or wider arithmetic for exclusive ends, sums and counts. The numerical span between the lowest and highest region is not the image length or required storage size.

Before the manifest is verified, the receiver can still bound writes using the transport fields:

- **Claimed total count:** T = numBlocks, bounded by protected local block and metadata limits. Unseen indices have unknown types; do not infer N = T - 1.
- **Image count:** count unique received image blocks, each carrying at least one byte, against the protected image-chunk and included-byte limits. Once all types are known, actual L MUST satisfy N <= L <= 432 x N.
- **Manifest fragments:** bound fragment count, offsets, lengths and total unique coverage under section 6.4 independently of image bytes.
- **Received lengths:** maintain a checked sum of unique image U values, excluding duplicates; it MUST fit local limits and eventually equal the sum of signed region lengths. A matching total alone does not prove exact per-region coverage.
- **Each chunk:** its useful address range and local candidate mapping MUST fit local limits before it is written.
- **Target address:** each useful range MUST satisfy protected local address policy before plaintext writes, even if the manifest has not arrived. No address-span-sized allocation or gap write may be inferred from sparse headers. These checks are provisional; signed region policy, exact coverage and every region digest must pass before authorization.

A receiver MAY impose protected per-role chunk capacities: C for images and C_manifest for manifest fragments, each from 1 to 432. Document the limits and reject oversized blocks before decryption or plaintext storage. Manifest storage must support the declared M_max, but need not be one RAM buffer. A shared per-block decryption buffer can cover max(C, C_manifest); its size does not grow with the complete manifest.

For a region of 257 bytes at `0x08000000` and another of 12 bytes at `0x1FFF0000`, R = 2 and M = 200. This example targets a bootloader with R_max = 4 and a fixed 280-byte manifest capacity; the package uses only 200 manifest bytes. Recommended 256-byte splitting gives L = 269 and N = 3. The package has four blocks (2,048 bytes), without filling the gap. A receiver with local capacity C = 256 and 256-byte staging slots at `0x20000000` could map them as follows:

| Block | Useful content | targetAddr | Example staging address |
| --- | --- | --- | --- |
| 0 | 200-byte manifest (manifest type) | `0` | Bootloader-selected manifest buffer |
| 1 | 256 image bytes (image type) | `0x08000000` | `0x20000000` |
| 2 | 1 image byte (image type) | `0x08000100` | `0x20000100` |
| 3 | 12 image bytes (image type) | `0x1FFF0000` | `0x20000200` |

The canonical declarations are 244, 300, 48 and 56. Block 2 has three alignment-padding bytes inside its declaration and 428 zero bytes outside; block 3 has 420 outside. Block 1 has 176 outside, and the manifest has 232 outside. Encryption changes neither lengths nor addresses.

In this example only, one manifest occupies index zero, so image slot offset 256 x (i - 1) needs 768 bytes. That mapping is not a general rule: fragmented or interleaved layouts need a validated index-to-storage mapping. Unused slot tails are not image bytes. Staging addresses are local choices, not signed destinations.

A producer could instead choose one 257-byte chunk for the first region and one 12-byte chunk for the second: N = 2 and the package is 1,536 bytes. This needs a receiver supporting U = 257 and a suitable storage mapping, not the 256-byte slots above. The addressed image bytes, region table and signed manifest may remain unchanged. Rebuild transport numbering/counts and, if encrypted, start a new encryption run with a fresh package salt and re-encrypt every encrypted block under the new K_pkg. Do not reuse old ciphertext under changed AAD.

A package is 512 x (F + N) bytes. With a small manifest and mostly full 256-byte image chunks, this is about twice the included-byte size. Short chunks or extra manifest fragments increase that ratio; larger chunks reduce it. Gaps consume no blocks. The recommendation fits common flash pages, but each platform must handle its own erase/program alignment safely.

This overhead is accepted in favor of simplicity for the primary USB-update use case; see [the format rationale](../why-suf2.md#why-use-uf2).

Producers SHOULD emit blocks in ascending order. Receivers MUST accept any order, including the highest-numbered block first. Neither USB delivery nor filesystem write order establishes image order.

## 6. Manifest

The manifest contains a 56-byte header, exactly R region entries of 40 bytes each, and one 64-byte signature. Require R >= 1 and M = 120 + 40 x R. Unused entries are omitted. There is no four-region limit and no requirement to fit the manifest in one block.

**Format limits and implementation limits are different.** R is u32, and every manifest byte offset must fit u32. Require M <= 0x100000000 using wider arithmetic; equivalently, R <= 107,374,179. This is an encoding bound, not a practical resource recommendation.

**The maximum is fixed per system, not supplied by the file.** Before reception, the bootloader MUST know R_max from its build or trusted provisioning configuration and establish M_max = 120 + 40 x R_max within the encoding bound. The same protected limits apply at boot. Incoming or retained metadata MUST NOT set or raise them.

This gives the system a known maximum manifest capacity even though SUF2 has no universal four-region cap. A package MAY use fewer regions: require 1 <= R <= R_max and its exact M, subject to documented local policy. Knowing the maximum does not require every package to contain exactly R_max entries. Buffer allocation and physical storage remain implementation choices within that fixed capacity.

For example, a receiver with R_max = 4 may reserve 280 bytes and accept M = 160/200/240/280. Five, six and seven regions produce 320, 360 and 400 bytes and still fit one block. Eight produce 440 bytes and need fragmentation. Larger manifests are valid when the target's declared bounds support them.

Offsets below refer to the complete plaintext manifest, not an individual transport block. Fragments carry slices of that byte sequence under section 6.4; sizes are in bytes.

| Offset | Size | Value |
| --- | --- | --- |
| 0 | 4 | Manifest magic, ASCII `SUF2` (53 55 46 32) |
| 4 | 12 | Product name; fixed-width printable ASCII, zero-padded when shorter |
| 16 | 4 | Signing-key identifier (`u32`) |
| 20 | 4 | Region count, R (`u32`), nonzero and within format/local bounds |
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
- A bootloader that knows its section layout MAY impose protected expected starts and permitted lengths or exact sizes. Document their mapping for accepted region counts. Resource bounds do not replace range checks, signature verification, exact coverage or every region digest.
- There are no reserved manifest bytes in this layout. Do not append unused entries, arbitrary metadata or padding before the signature.

A plaintext manifest exposes its metadata, region table and digests; the digests permit confirmation of guessed contents. Encrypting every manifest fragment hides that serialized content in transit, not the transport headers. Partial manifest encryption hides only selected slices. Regions and included length can still be reconstructed from complete image transport.

The exact retained manifest MUST be recoverable as plaintext for boot verification. Its physical storage MAY be encrypted under [section 8.3](#83-storage-and-recovery-choices).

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

<a id="64-future-manifest-fragmentation-informative"></a>

### 6.4 Manifest fragmentation

1. Each manifest fragment identifies its offset O_b and useful length U_b. Before retention/decryption, require 1 <= U_b <= C_manifest, and O_b + U_b <= M_max with the last byte fitting u32. If M is already known, also require the end no greater than M. Use wider arithmetic.
2. Distinct global indices MUST NOT cover overlapping manifest bytes, even if their content is equal. Detect overlaps from retained descriptors before accepting the conflicting fragment. An identical retransmission at the same global index adds no bytes or completeness.
3. Authenticate each encrypted fragment before its plaintext is read, parsed or written to provisional manifest storage. Fragments may split any header field, region entry or signature; there is no alignment requirement on offsets or useful lengths.
4. Once the header bytes needed for R are available, validate R and derive M within protected bounds before using table/signature offsets. This structural check is not signature authorization. Recheck every retained fragment against M; reject any bytes beyond its end.
5. Before signature verification, require exactly one complete serialized manifest: distinct fragment ranges cover 0 ... M - 1 exactly, with no gaps or extra bytes. Missing global indices remain incomplete; complete reception with missing manifest bytes fails verification.
6. Manifest and image blocks share the global sequence in section 5. Their counts MUST be nonzero, sum to T and satisfy documented total/per-role limits. Require F <= M <= 432 x F with wider arithmetic. Do not restart numbering, count retransmissions as fragments or assume a manifest prefix.

Fragmentation does not require a complete RAM buffer. A bounded storage mapping may expose the assembled plaintext view for verification and retention. All fragments belong to the one manifest authorizing this image; independently signed components are outside this profile.

For release compatibility, see [section 11](#11-releases-and-compatibility).

## 7. Cryptographic construction

### 7.1 Whole-image authorization

The signature authorizes the target familyID, every region start, length and plaintext digest, plus the other manifest metadata. Transport encryption fields and chosen chunk boundaries are not signed. There is no separate digest of encrypted data and no whole-image GCM operation.

- **Region digest D_j** = SHA-256 of exactly the L_j plaintext bytes in region j, in increasing address order starting at S_j.
- **Signed message** = `"SUF2-REGION-MANIFEST"` || `0x00` || manifest[0..M - 65].
- **Signature** = ECDSA P-256 with SHA-256 over the signed message.

Region digests contain raw plaintext only: no domain prefix, address/length descriptor, transport header, nonce, tag, padding or gap bytes. The signed table separately binds each digest to its start and length. Do not substitute one digest of concatenated regions or the earlier `SUF2-MAPPED-IMAGE` descriptor stream.

The signed message covers the exact serialized header and all R entries, excluding only the final 64-byte signature. Its length is `77 + 40 x R`; for R = 1 ... 4, this is 117, 157, 197 or 237 bytes. Fragment boundaries do not enter the signed message. It is not a re-encoded manifest or a signature over only the digests.

Re-splitting identical signed regions into different valid transport chunks may change N but does not change region digests or the signed manifest. Receivers MUST still prove exact received coverage before authorization. Changing familyID, security_version, a region address, length, digest or creation metadata changes signed bytes and requires a new signature.

Before hashing, validate the signed region table, local bounds and candidate-storage mapping. Hash each region independently, reading exactly its signed length from actual storage's plaintext view. A SHA-256 context may be reused between regions; simultaneous contexts are not required. Storage encryption does not change the input. At final addresses, no transport chunk map is needed.

Hash the signed message once with SHA-256. Implementations MUST NOT hash twice by passing a hash to a library call that expects a message. Store `r || s` as two 32-byte big-endian integers.

With n the P-256 group order (`0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551`), require 1 <= r <= n - 1 and 1 <= s <= (n - 1) / 2. Producers MUST replace a larger s with n - s; verifiers MUST reject out-of-range values. Low-S rejects the alternate high-S form of a valid signature.

### 7.2 Independent block encryption

**Package-key derivation.** Provision a uniformly random 32-byte K_master dedicated to this SUF2 derivation profile. It MUST NOT be used directly as an AES-GCM key or for another protocol. For each new encryption run, generate one fresh 16-byte package_salt with a cryptographically secure random generator. Use [RFC 5869 HKDF](https://www.rfc-editor.org/rfc/rfc5869.html) with SHA-256, both Extract and Expand:

```text
PRK   = HKDF-Extract(salt = package_salt, IKM = K_master)
K_pkg = HKDF-Expand(PRK, info = "SUF2-PACKAGE-AEAD-v1", L = 32)
nonce = u32(blockNo) || bytes[8] of zero
```

The info string is exactly 20 ASCII bytes, with no terminator. K_pkg is 32 bytes. The nonce is exactly 12 bytes: the actual global block number encoded little-endian, then eight zero bytes. It is never transmitted. Both types share one namespace. Nonces MUST NOT use image ordinals, storage-slot indices or restarted per-type numbering.

**Receiver key cache: an explicit profile constraint.** Bind the nonzero master-key ID and exact salt when the first encrypted block is retained. Derive K_pkg exactly once on first encrypted processing, then reuse the same actual key for subsequent encrypted processing and duplicate authentication. Software or hardware key storage is permitted. Buffer-only reception may defer derivation; signed-only sessions require none.

Before key use, require exact ID/salt equality. A mismatch fails without rekeying. Plaintext blocks cannot alter the selection or cache. Derivation errors, or an unavailable/invalid initialized key when retained encrypted work requires it, MUST be reported and fail the session; do not silently rederive.

The key MAY be cleared once collection is closed and every retained encrypted block has been successfully processed. Do not clear it while encrypted work remains. Preserve the derivation marker until local reset: cleanup does not permit another derivation in that session. Reset discards key, selection and marker.

Exactly-once derivation is a deliberate receiver-profile rule for predictable work and stable key selection, not a mathematical requirement of HKDF. It is the explicit exception to implementation freedom over internal caching described in section 1.2.

For encrypted block b = `blockNo` with useful length U:

- **AAD** = `"SUF2-PACKAGE-BLOCK-AEAD"` || `0x00` || `u32(familyID)` || `u32(transport flags)` || `u32(encryption master-key identifier)` || `u32(numBlocks)` || `u32(b)` || `u32(targetAddr)` || `u32(U)` || `package_salt`.
- For a manifest fragment at global index b, encrypt exactly manifest[O_b..O_b + U - 1], including any signature bytes in that slice. Set `targetAddr = O_b`.
- For image ordinal i at global index b_i, encrypt exactly P_i, the U_i plaintext bytes at A_i. Use b_i, not i, as the nonce index. Do not encrypt gaps or slot padding.
- Use AES-256-GCM with K_pkg, the constructed nonce and AAD to produce U ciphertext bytes and a 16-byte tag.
- Repeat package_salt in every encrypted block, place tag and ciphertext at the offsets in [section 3](#3-uf2-derived-transport-profile), then zero-pad the stored content.

AAD is exactly 68 bytes: the 23-byte domain and its zero terminator, seven little-endian u32 fields, and the exact 16-byte salt. Full flags bind type; targetAddr binds the image address or manifest offset. No block needs the manifest to derive its key. `payloadSize` is not in AAD, but its canonical value follows the authenticated U.

Before derivation or decryption, apply available type, index, range, U and association checks under sections 4-6. Checks needing the complete manifest follow authenticated assembly. AAD binds the listed transport claims, not a unique signed image; exact coverage and final region verification provide that binding. Earlier `SUF2-CHUNK-AEAD`, `SUF2-BLOCK-AEAD`, `SUF2-MAPPED-BLOCK-AEAD` and `SUF2-REGION-BLOCK-AEAD` domains MUST NOT replace this domain.

The receiver MUST verify the block's tag before writing its decrypted bytes to candidate storage, parsing a decrypted manifest, or exposing plaintext outside the bounded decryption buffer. Library output before tag verification is untrusted and MUST NOT be released.

A valid GCM tag does not replace signing authorization: a holder of K_master can derive package keys and produce tags. Only verified manifest authorization, exact coverage and all signed region digest comparisons authorize the complete image. Signed-only chunks likewise remain provisional until these final checks; they have no individual data signature.

**Freshness and reuse.** A package_salt MUST NOT be reused for a new encryption run under the same actual K_master, across all producers. Producers MUST NOT accept user-supplied salts or nonces. Encrypt each selected global index only once per run. On encryption failure, discard the run and start with a fresh salt.

Exact copying or retransmission needs neither new salt nor new encryption. Changing content, signature, coverage, chunking, a key label or any authenticated header requires a fresh salt and re-encryption of every encrypted block, even if the signed manifest can be reused.

Random salts make coordination probabilistic, not infallible: for q independent runs under one master key, salt-collision probability is approximately `q x (q - 1) / 2^129` while small. For example, 2^32 runs give a probability of about 2^-65. A repeated salt would repeat K_pkg and can repeat nonces, so CSPRNG quality, master-key protection and fleet-scale risk assessment remain necessary. A receiver cannot establish that a producer generated a fresh salt; the salt is not replay prevention or proof of a unique signed image.

**Usage limits.** K_master is HKDF input, not the AES-GCM key. The previous shared 2^32 random-IV encryption-invocation ledger across producers is no longer a requirement of this profile. Each K_pkg uses only deterministic 96-bit nonces with distinct 32-bit block numbers, within the bounded numBlocks of one run; counters MUST NOT wrap. [NIST SP 800-38D sections 8.2.1 and 8.3](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf) distinguish this deterministic construction from the random-IV blanket limit. Per-derived-key uniqueness, GCM data/forgery limits and aggregate salt-collision risk still apply; this is not an unlimited-use claim.

For example, a 1 MiB image with 256-byte chunks and a single-fragment manifest uses 4,097 blocks. A producer may assign index zero to that manifest and 1 ... 4,096 to images; those are then the actual nonce indices. Other valid numbering is permitted. Distributing an already-created package needs no additional encryption.

### 7.3 Producer sequence

1. Preserve included addresses/bytes, reject overlaps and merge adjacent included bytes. Check format bounds and the target's documented limits without changing the image to fit them.
2. Construct the exact M-byte manifest: header, used region entries and signature space. Validate numeric and name inputs before encoding. Use the same target familyID in the signed header and every outer header.
3. Hash each region's exact plaintext, write its start/length/digest, then sign the complete manifest and normalize low-S.
4. Split image regions and the serialized manifest into valid chunks. Assign globally unique indices; image indices follow address order. Manifest fragments use their byte offsets, not a required index prefix.
5. Choose each block's encryption mode. Common options are **none**, **firmware only**, and **all blocks**. Selective mixtures MAY be produced subject to receiver policy.
6. If any block is encrypted, select a nonzero provisioned master-key ID, generate one fresh salt and derive K_pkg. Encrypt each selected block exactly once using its actual global index and the section 7.2 AAD. Plaintext blocks carry canonical zero key/salt/tag placeholders.
7. Write T, typed flags, useful lengths, canonical payload declarations and zero padding. Do not interleave updates in one receiver session.

## 8. Receiver behavior

### 8.1 Sector classification and block processing

1. If any outer block magic differs from [section 3](#3-uf2-derived-transport-profile), ignore the sector. This includes standard UF2's first magic, `0x0A324655`, even when the block carries the expected target MCU family ID.
2. If `familyID present` is clear or the family ID differs from the protected local target family ID, ignore the block. It is not input for this target and MUST NOT start, change or fail a session.
3. For a recognized SUF2 block, apply the session-state rules in [section 8.2](#82-sessions) first. Once collection is closed, incoming blocks MUST NOT change the retained package, candidate or verification result.
4. With no session or while collecting, check the transport structure, local bounds and session association. A failure enters Failed and reports its cause.

A receiver MUST NOT fall back to accepting plain UF2 as authorized firmware.

**Buffering.** Before retaining a block, check its layout, type, global index/count, role-specific offset/address, U, padding, local bounds and association. Apply section 6.4 to manifest ranges and section 5 to image ranges. Buffering need not decrypt or verify the manifest. It MUST NOT modify an eligible application, loader, keys, policy or installed-manifest storage.

**Storing plaintext.** Before storing an image chunk's plaintext, the receiver MUST:

1. Check its transport fields, useful address range, known map ordering and chosen candidate mapping against protected local address policy and fixed included-byte, chunk, metadata and storage limits, using checked arithmetic. If a verified manifest is available, require the chunk to lie wholly within one signed region before writing it. Reject any already observable coverage conflict. Buffered input is checked again when processed; having been received earlier does not make it trusted.
2. Apply the local encryption policy ([section 9.3](#93-encryption-policy)). For an encrypted chunk, reject key ID zero, require exact key-ID/salt association and use the session's cached K_pkg, deriving it only on first encrypted processing as in [section 7.2](#72-independent-block-encryption), then verify/decrypt. For a plaintext chunk, require a zero key identifier, salt and tag without key derivation or cache changes.
3. Make sure the chosen destination is not boot-eligible while it is being modified ([section 8.3](#83-storage-and-recovery-choices)).
4. Write U_i plaintext bytes to validated candidate storage and associate `(b_i, A_i, U_i)` with that destination. Direct installation uses A_i. A simple global-indexed staging example reserves S x T bytes and maps images to S x b_i, leaving manifest indices unused. A compact image-only map MAY instead assign stable slots locally. Validate all offsets/capacities before use; neither mapping determines nonce indices. Preserve earlier chunks, gaps and protected state during aligned flash operations.

**Timing.** Image blocks MAY be processed before any manifest fragment arrives, after manifest verification, or after full collection. Arrival-order independence does not require immediate processing.

**Manifest checks.** A receiver MAY defer manifest verification until [section 9.1](#91-candidate-verification-and-commit), but MUST complete it before copying a candidate as authorized firmware or committing eligibility. Earlier plaintext writes do not exempt it from any check.

Before using a manifest fragment's plaintext, apply encryption policy and authenticate/decrypt it if encrypted. Assemble its exact bytes under section 6.4. A failed tag MUST NOT reach parsing or provisional plaintext storage. A buffer-first receiver MAY retain original encrypted fragments until processing.

### 8.2 Sessions

Use fixed local included-byte/block/map/storage limits, checked arithmetic and completeness tracking for the manifest and every image chunk. `numBlocks` MUST be at least 2 and no greater than the local block limit; `blockNo` MUST be less than `numBlocks`. Retain enough bounded address/length and conflict metadata to validate the complete map and earlier chunks. A sparse numerical address span MUST NOT determine buffer size or completeness.

The following are logical states, not required API or implementation names. Track receipt separately from processing: a buffered block can be received without its chunk having been decrypted or written.

| State | Event | Action |
| --- | --- | --- |
| No session | First SUF2 block fails an applicable check | Enter Failed without writing its candidate bytes |
| No session | First block passes transport checks | Start Collecting one update with its target family and count; establish a master-key identifier and salt only if this block is encrypted; buffer or process the block |
| Collecting | New matching block | Buffer or process it; mark received only after successful retention; mark a chunk processed only after its checks and plaintext storage succeed |
| Collecting | Manifest fragment is processed | Authenticate if encrypted, validate its range and retain exact bytes; derive bounded M when header bytes are available; signature verification waits for complete assembly |
| Collecting | Identical duplicate | Accept without rewriting flash or changing completeness |
| Collecting | Failed check, conflicting duplicate, different session fields, or storage failure | Enter Failed; never silently switch packages |
| Collecting | All T global indices received | Close collection and enter Collected; type counts and exact manifest/image coverage still require final checks |
| Collected | Begin final processing | Enter Verifying; process buffered blocks and perform [section 9.1](#91-candidate-verification-and-commit) |
| Verifying | All required checks and durable commit succeed | Enter Committed |
| Collected / Verifying | Retained-input, cryptographic, policy, storage or commit failure | Enter Failed; do not authorize the candidate |
| Collected / Verifying / Committed | Any incoming SUF2 block, including duplicates or malformed input | Ignore without authentication, duplicate comparison or stored-data readback; do not change state or interrupt local work |
| Failed | Any incoming SUF2 block | Report and drop until local reset |

**Incoming input versus local failure.** The closed-state ignore rule applies only to new incoming traffic. Failures while processing retained blocks, verifying the candidate or committing storage still enter Failed and are reported before commit. Boot read/decryption/verification failures still prevent execution and enter trusted recovery. Ignoring traffic cannot suppress those failures.

**Duplicates during collection.** Identity covers the complete original 512-byte block, including salt, tag and padding, not just plaintext. Closed states perform no duplicate classification.

A receiver MAY compare retained original blocks, use a SHA-256 fingerprint per block, or use the conditional authenticated plaintext-readback method below. It MAY combine these methods, but each comparison MUST preserve complete original-block identity. Discarding ciphertext does not remove this requirement.

A GCM tag alone MUST NOT replace full-block conflict detection. Changed ciphertext can carry the original tag, and a master-key holder can construct different authenticated ciphertexts with equal tags. Tags are not collision-resistant full-block fingerprints. Canonical payload sizing removes alternative valid declarations, not these ciphertext conflicts.

**Authenticated plaintext readback (optional).** A receiver MAY avoid retaining original bytes or fingerprints for an already-processed block only when it preserves that block's exact original plaintext, original descriptors and comparison context unchanged and readable. The original block MUST have passed transport and association checks and successful content processing, including GCM verification if encrypted. This does not authorize the image before final manifest, coverage and region-digest checks.

For a repeated index, the receiver MUST:

1. Validate framing, canonical payload sizing, placeholders and padding under section 3. Match the original family, count, index, address/offset, U, full typed flags, key ID and salt using retained descriptors/context. For an originally plaintext block, match canonical zeros, not the session's encrypted selection. Equal U determines equal canonical `payloadSize`.
2. For an encrypted duplicate, verify its GCM tag again with the session's cached K_pkg and the matching original nonce/AAD context before comparing plaintext. Do not derive another package key, release unverified plaintext or rewrite candidate storage. For a plaintext duplicate, enforce the canonical zero key/salt/tag without lookup or derivation.
3. Compare the original U bytes through the original validated storage mapping, never a destination or length selected by the repeated header. For a manifest fragment, compare its exact serialized slice, including any signature bytes, not parsed/re-encoded fields. Platform-encrypted storage must expose the unchanged original plaintext view.
4. Classify the input as identical only when all context and useful bytes match; otherwise apply the session-state rules for failed checks or non-identical input. Duplicate handling MUST NOT rewrite bytes, replace descriptors or advance receipt/processing completeness.

For fixed key, nonce, AAD and plaintext, GCM determines ciphertext and tag uniquely. Successful repeat authentication plus equal original context/plaintext therefore proves equal ciphertext/tag. Canonical framing, payload sizing and padding complete equality of all 512 bytes. Different valid ciphertexts with equal tags fail the plaintext comparison.

This method MUST NOT force processing of buffered blocks. Until successful processing, use originals or fingerprints. During collection, preserve usable evidence before reusing comparison storage or changing its plaintext view; otherwise refuse the change. Missing evidence is an error, not duplicate success, and changed candidate bytes cannot reconstruct the original.

At collection closure, duplicate-only evidence MAY be released. Retain descriptors, buffers and state still needed for deferred processing, exact coverage, copying or recovery. Package-key cleanup follows section 7.2.

Required storage/read failures MUST be reported and fail an uncommitted session. Closed-state incoming traffic performs no comparison read; actual local failures still prevent authorization or boot.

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

Once destructive writes begin, an incomplete, invalid or policy-incompatible package (even if validly signed) can cost the old application. The device remains in trusted recovery until a complete authorized image is installed.

No particular strategy, journal or preservation of the previous application is mandatory. The integration MUST document its chosen strategy, flash limits and failure behavior. Rejection before destructive writes MUST leave the installed application unchanged; after those writes, recovery rather than old-image preservation may be the guarantee.

**Platform storage encryption.** The platform MAY store the candidate, installed image and retained signed manifest encrypted using its own mechanism, such as inline/XIP decryption hardware or device-encrypted internal flash. This is independent of SUF2 transit encryption and does not change any signed address, region length, plaintext digest or manifest byte.

Candidate and destination verification MUST read the plaintext view of actual stored content. Boot verification MUST hash the decrypted view of every included region, with executable bytes matching what will actually execute at the authenticated addresses, not the stored ciphertext or a separate pre-storage input copy. The retained manifest MUST be recoverable as its exact M-byte serialized plaintext for bounded parsing and signature verification. The platform MUST ensure execution uses the same verified plaintext view and protect the storage mapping and decryption configuration against exposing unchecked bytes.

At-rest keys, algorithms, storage encodings and decryption mechanisms are outside the SUF2 profile. Before committing eligibility, the platform MUST durably store the image, retained manifest, destination association and any platform state needed to recover their verified plaintext views. Failure to obtain those views, including decryption or read failure, MUST be reported and prevent candidate authorization or application boot; boot failure enters trusted recovery.

Package metadata cannot select or weaken this policy. Retained eligibility records, manifests, image maps, journals and slot selection are not trusted merely because a transfer began.

**Retained region table and storage mapping.** Preserve the exact M-byte signed manifest and durably associate it with the verified destination. At final target addresses its region table supplies every boot range/digest; no transport map is needed.

Reception may still need bounded type, global-index, address/offset, length and storage descriptors. Manifest fragments require exact assembly; image staging requires a validated mapping to signed addresses. Neither map is signing authorization. If recovery reuses staged content, preserve and revalidate the necessary mapping. It may be discarded after verified installation when final-address reads no longer need it.

**Installation recovery.** Once reception and candidate verification ([section 9.1](#91-candidate-verification-and-commit), steps 1-3) have completed, the platform MAY recover an interrupted copy or commit without retransmission. After reset, it MUST repeat the manifest, policy, signature and complete stored-image checks in [section 9.2](#92-boot-verification) on the candidate, validate recovery-state fields and preserve the verified source through copying. Recovery need not reconstruct transport blocks or reception completeness; final destination verification and durable commit still follow [section 9.1](#91-candidate-verification-and-commit), steps 4-5. A journal can locate work, but cannot authorize firmware. If no complete candidate can be re-authenticated, recovery requires a fresh transfer.

### 8.4 Resource estimates (informative)

These examples use 256-byte splitting for contiguous 64 KiB (N = 256) and 1 MiB (N = 4,096) images, with one manifest fragment (F = 1) at index zero. Other layouts use actual F and N, not counts inferred from L:

| Item | 64 KiB image | 1 MiB image |
| --- | --- | --- |
| Complete SUF2 package, including manifest block | 131,584 bytes | 2,097,664 bytes |
| Compact plaintext candidate, useful bytes only | 65,536 bytes | 1,048,576 bytes |
| Compact image-only fixed slots with C = S = 432, before alignment overhead | 110,592 bytes | 1,769,472 bytes |
| Address/offset and length descriptors for all blocks, excluding type/mode and storage-map overhead | 2,056 bytes | 32,776 bytes |
| Retained one-region signed manifest, excluding platform record overhead | 160 bytes | 160 bytes |
| One completeness bitmap for all blocks | 33 bytes | 513 bytes |
| SHA-256 fingerprint for every original block, if this strategy is used | 8,224 bytes | 131,104 bytes (128 KiB plus 32 bytes) |
| Packed original type/encryption mode, if not already retained in descriptors | 65 bytes | 1,025 bytes |

With original offset/address and U descriptors plus session context, two packed bits per global block can record type and encryption mode. Canonical `payloadSize` follows U. If type is already retained, readback needs only the encryption bit: 33 or 513 additional bytes in these examples. Packing is an implementation option, not a wire field or a universal minimum.

Completeness/processing tracking, validated storage mappings, stable original plaintext and crypto contexts remain separate costs. Unprocessed buffered blocks still need originals or fingerprints during collection.

These are separate costs, not a mandatory RAM allocation. Plaintext lengths do not include platform-specific storage-encryption overhead or decryption state; integrations must account for those separately. Buffered receivers can compare retained original blocks instead of storing a second fingerprint array. Incremental receivers can keep conflict metadata in suitable storage rather than RAM. Account for separate processing progress if receipt and processing are deferred, and for storage alignment and endurance. Implementation sizing guidance is in [design guidelines section 9](../implementers/design-guidelines.md#9-resource-planning).

## 9. Final and boot verification

### 9.1 Candidate verification and commit

After the manifest and all image blocks have been received, the receiver MUST finish any deferred processing and verification:

1. Verify the manifest and reception description:
   - Require all T global indices, with F >= 1 manifest fragments and N >= 1 image chunks.
   - Process buffered manifest fragments under sections 8.1 and 6.4. Enforce policy and GCM before using encrypted plaintext; require exact manifest coverage before signature verification.
   - Check M/R against protected bounds, both name encodings, signature and protected product/region policy, including configured section constraints.
   - Require signed familyID to match every collected block and the protected target. Apply any separate security_version policy only after signature verification.
   - Validate image index/address order and exact per-region coverage. Matching totals alone cannot authorize reception.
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

1. Obtain the bounded plaintext view of the retained manifest, using platform decryption if needed. Validate its length against M_max before parsing, then require 1 <= R <= R_max and M = 120 + 40 x R before table/signature offsets. Check magic, both name encodings and the sorted, maximal, nonempty region table. Transport fragment boundaries are irrelevant.
2. Require the retained signed familyID to match protected local target-family configuration, and check the product name, derived included length and every signed region against protected local boot policy, including configured expected starts and length constraints. Validate each read range using wider arithmetic. Creator and timestamp are informational only.
3. Select the provisioned signing key and verify the signature, including low-S ranges. Only then apply any separately defined platform security_version policy; no rollback enforcement is required by this profile.
4. Recompute each section 7.1 digest from exactly L_j installed bytes in the plaintext view at S_j, using platform decryption if needed, excluding gaps and padding, and compare with its signed D_j. Executable bytes MUST match the view used for execution. A digest of stored ciphertext MUST NOT substitute for this check. All regions must pass.

If any check fails, do not start the application; enter trusted recovery. No SUF2 transit ciphertext, transport flags, master-key identifier, K_master, K_pkg, package salt, nonce, GCM tag or reception chunk map is required for boot verification. Platform-managed at-rest keys or decryption state MAY be needed to obtain the plaintext views; SUF2 does not define them. The signed manifest's region table is mandatory; never replace it with an unverified local table. Transport-encryption information is not retained in the signed manifest; the section 9.3 encryption policy applies only to package reception.

Keep checked bytes unchanged until execution; see [trust-chain.md](../reference/trust-chain.md#2-requirements-for-a-verified-boot-claim).

### 9.3 Encryption policy

A producer can build signed-only, firmware-only encrypted, fully encrypted or selectively mixed packages from the same plaintext signed manifest. The producer chooses block encryption; the receiver independently decides whether those choices satisfy protected local policy. Typical receiver choices are:

- **Optional encryption:** accept any mixture of plaintext and encrypted blocks, including a plaintext image with an encrypted manifest. Every encrypted block must pass GCM verification; every image still requires signature and final-digest verification.
- **Firmware encryption required:** reject every plaintext image block before candidate writes, including blocks that arrive before the manifest. The manifest MAY be plaintext or encrypted.
- **All-block encryption required:** require encryption of every manifest fragment and image block, independent of global indices. Reject plaintext manifest fragments before using their bytes and plaintext images before candidate writes.
- **Plaintext transport only:** accept signed-only packages and reject encrypted blocks, even if a master key is provisioned. A device with no master key also cannot accept encrypted blocks.

A receiver MAY reject policy-incompatible blocks before buffering. When policy is enforced during deferred processing instead, no incompatible plaintext may be released, parsed as a manifest or written to candidate storage. Track the required encryption coverage for the manifest and all image blocks; the presence of one encrypted block MUST NOT satisfy a policy requiring encryption of others.

This policy MUST be held in protected local configuration. Package fields and producer settings cannot select or relax it.

The signature authorizes the plaintext image, not how it was transported. Anyone holding plaintext and the signed manifest can repackage individual blocks or the complete package without encryption, so only the receiver's local policy can refuse that mode. Signing remains mandatory for every producer option; partial encryption does not make plaintext portions confidential.

## 10. Installation (informative)

For the required storage and recovery outcomes, see [section 8.3](#83-storage-and-recovery-choices). For practical flash-layout and resource choices, see [design-guidelines.md](../implementers/design-guidelines.md).

## 11. Releases and compatibility

The package has no independent numeric format-version field. The first published release MUST freeze and record its exact wire contract and per-block discriminator, with matching producers and receivers. This draft is not that release.

Before publication, release documentation MUST identify the matching producer and receiver implementations. After publication, an incompatible contract change MUST belong to a new release and define unambiguous on-wire discrimination, with matching domain separation where cryptographic constructions change.

Current wire definitions are in sections 3-7, not a second release schema here. This revision permits fragmented manifests, type-independent indices and implementation-defined region limits, and requires canonical payload declarations. It replaces the earlier single-block/four-region draft; retaining its typed flags in this unfrozen revision is not backward compatibility.

Earlier contiguous, mapped-image and untyped region contracts are not interchangeable. They used different IDs, headers, manifests or signed/hash inputs.

The direct-key region draft used a 40-byte header, 436-byte maximum, flags 4/5, transmitted nonces and `SUF2-REGION-BLOCK-AEAD`. The untyped HKDF draft used flags 6/7 with an implicit manifest at zero. Exact flag checks reject earlier values 0/1, 2/3, 4/5 and 6/7 before candidate writes; untyped HKDF receivers similarly reject typed values. Standard UF2 first magic is ignored. These unpublished revisions are not compatibility guarantees.

Migration from prototypes changes signing, manifest layout and boot verification and requires matching producers/receivers. Earlier 48/52-byte signed headers also differ: security_version and signed familyID require new signing. Direct-key migration additionally needs dedicated master-key provisioning and HKDF. Any changed encrypted transport requires a fresh salt and re-encryption of every encrypted block; changing only a parser or key label is insufficient.

After publication, incompatible contracts MUST use disjoint per-block framing or flag patterns that old receivers inspect before candidate writes. A different first magic makes old receivers ignore the block. A new flag pattern works only at an invariant location checked before writes. Never reuse the same accepted pattern for incompatible layouts or security meanings.

Family ID identifies the MCU, not the format version. Manifest-only changes cannot discriminate image-first delivery, and a release name alone cannot distinguish incoming bytes. This must be settled before freezing a release, not left to parser inference.

A block carrying this contract's magic and expected target family ID but a layout or value this contract does not define is rejected, not ignored. Receivers MUST NOT infer a release, negotiate weaker checks or silently reinterpret incompatible layouts. Reserved bytes are not a substitute version or extension mechanism.

## 12. Explicit non-features

Anti-rollback enforcement or protected monotonic-counter management, timestamps as authorization, extensible tags, compression, independently versioned components or multi-package transactions, bootloader self-update, resuming an interrupted reception, public-key recipient wrapping, key distribution and SUF2-defined encryption at rest. Platform-managed encrypted storage is permitted under [section 8.3](#83-storage-and-recovery-choices), but its keys and mechanisms are not specified here. The signed security_version field is present, but does not itself enforce rollback protection. Multiple address regions in one authenticated image are permitted; they share one authorization and commit decision.

## 13. Open items

This remains a design proposal, not a security-reviewed or hardware-validated format. Review the changed layout and block construction independently before freezing a release.

**Prototype support:** all current packers and firmware receivers use standard UF2 first magic `0x0A324655`, former fixed SUF2 family ID `0x1E0424ED`, a package identifier and a 68-byte transport header. Signing-key IDs are 16-byte public-key hash prefixes; AES IDs are opaque 16-byte labels. Their payload declaration is 476 and image chunks are limited to 256 bytes.

Python and .NET emit contiguous signed-only packages with flags 0. Portable firmware implements contiguous flags 0/1, one package-wide encryption mode, a plaintext `SUF2MFST` manifest and image-only `SUF2-CHUNK-AEAD` using chunk index k when keys and a supporting port are provisioned. It rejects later flags 2/3, 4/5, 6/7 and 8/9/10/11 in recognized earlier-framing blocks and cannot receive encrypted manifests.

No current packer or firmware receiver implements this draft's integer key IDs, target family IDs, 44-byte envelope, canonical payload declarations, variable chunks, fragmented region manifest, typed flags, HKDF keys, implicit nonces, exact coverage or per-region boot verification.

Current tools and receivers still use opaque 16-byte product IDs, supplied as 32 hexadecimal digits to the packers. They do not implement the 12-byte product name, timestamp/creator metadata, signed security_version/familyID, variable M or signed region-table verification. Their existing 256-byte manifests and boot checks remain unchanged. No implementation has migrated to this contract.

The browser dashboard preserves previous flags 0 for **None**, and experimentally emits earlier per-block flags 2/3 for **Firmware only** and **All blocks**, including encrypted manifests. It uses direct AES keys and random transmitted nonces, rejects repeats within a package, but does not enforce the older random-IV construction's shared lifetime accounting. It has not migrated to dedicated K_master provisioning, fresh package salts, HKDF or implicit block-number nonces. Removing the old ledger requirement from this new construction does not make existing encrypted output conformant or cure its random-IV limitations. See the [dashboard limits](../../host/direct/README.md#random-nonce-limitation).

Existing tests establish selected producer, transport and previous-receiver behaviors, not full conformance to this revision or hardware assurance.

All current host tools normalize to a contiguous image. Explicit HEX gap filling in the dashboard creates included filler bytes; it is not sparse region-table support. This documentation-only revision does not change parsers, emitted packages or installed loaders. Repackaging and migration require matching producers, receivers and durable region-manifest association.

| Task | Notes |
| --- | --- |
| Region-table migration | Implement sections 3-9, including fragmented manifests, global type-independent indices, documented limits and per-region final/boot verification |
| Integer key-ID provisioning | Define matching producer/device signing and dedicated master-key ID maps; reject zero signing/encryption selections, unknown IDs and ambiguous mappings |
| Encrypted producers | Implement HKDF, fresh CSPRNG package salts, one encryption per block number and new-run retry rules; assess salt-collision risk instead of substituting a local counter for the old direct-key ledger |
| Conformance coverage | Implement and report the remaining revised catalogue cases for each supported strategy |
| Test vectors | Publish images across declared region limits and encryption modes; include fragmented manifests, raw digests, changed-region attacks and reordered reception |
| Resource costs | Measure reception/candidate-map limits, manifest retention, duplicate fingerprints, per-region boot hashing, flash alignment and short-region overhead |
| Storage integrations | Demonstrate sparse candidate mapping, preservation of excluded bytes and interruption-safe map/image/manifest commit; separately authorize any special configuration regions |
| Release compatibility | Bind the first published contract to its release and matching implementations |

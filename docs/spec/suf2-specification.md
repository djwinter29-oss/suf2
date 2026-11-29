# SUF2 specification

SUF2 (Secured UF2) keeps UF2's file-copy update workflow and adds signed firmware metadata. A package contains a manifest and addressed image blocks. Image chunks carry 1 to 432 useful bytes; 256 bytes is recommended. Blocks may arrive in any order.

The manifest authorizes the firmware's product, target family and address regions. The receiver may store candidate data as it arrives, but the image becomes bootable only after its signature, local policy, exact coverage and plaintext SHA-256 region digests pass. The loader checks the installed firmware again before every application start.

**This is a SUF2 file-format specification, not a bootloader architecture specification.** It defines the file's meaning and the validation outcomes needed to use it as authorized firmware. Implementations choose their delivery transport, buffering, scheduling, storage and software architecture. The platform supplies the trusted boot path and enforces the checks.

### How SUF2 works

A producer turns one firmware image into a package of 512-byte blocks. The image is described by a signed manifest: a short list of address regions, each with its length and SHA-256 digest, plus the product, target family and a security version. Because every block says where its data belongs, blocks may arrive in any order, and a receiver can write them as they come.

The manifest may fit in one block or be split across several. Its fragments and the image chunks share a single numbering of the whole package, and that number also selects the nonce when the package is encrypted.

Receiving data is not the same as trusting it. A package becomes eligible to boot only after the receiver has the complete manifest, has checked its signature and the device's own policy, has confirmed that the stored image matches every region exactly, and has compared the digests. The loader repeats the check at every boot.

### Reading guide

| If you are... | Start here |
| --- | --- |
| Learning what SUF2 provides | [Scope and design choices](#1-scope) |
| Building a file producer | [Transport](#3-uf2-derived-transport-profile), [image layout](#5-package-layout), [manifest](#6-manifest) and [cryptography](#7-cryptographic-construction) |
| Designing a receiver | [Validation](#8-receiver-behavior) and [final/boot verification](#9-final-and-boot-verification) |
| Planning a board integration | [Implementation choices](#12-implementation-choices-informative), [storage](#83-storage-and-recovery-choices) and [resource examples](#84-resource-estimates-informative) |
| Checking compatibility | [Compatibility rules](#11-releases-and-compatibility) |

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

SUF2 defines wire encodings, cryptography and validation outcomes. Optional AES-256-GCM protects selected transit content, including manifest fragments; digests always cover plaintext. Protected [receiver policy](#93-encryption-policy) selects accepted encryption modes.

Platforms MAY encrypt storage independently under [section 8.3](#83-storage-and-recovery-choices); at-rest keys and mechanisms are outside SUF2. The signed `security_version` lets a platform apply its own rollback policy. SUF2 itself does not enforce rollback, distribute keys or resume an interrupted reception.

Receivers MAY buffer, stage encrypted blocks, process incrementally or combine strategies. Arrival order need not determine processing order. Destinations may be staging, an inactive slot or destructive recovery.

All strategies MUST enforce bounds and authenticate encrypted plaintext before release. Manifest, policy, exact coverage and installed digests MUST pass before eligibility; verify retained manifest/image on every boot.

See [trust-chain.md](../reference/trust-chain.md) for loader/key/policy protection, [security-design.md](../security/security-design.md) for rationale, and [design-guidelines.md](../implementers/design-guidelines.md) for implementation choices.

### 1.1 Design considerations (informative)

1. **Independent interpretation:** reordered/repeated filesystem writes require self-describing blocks. Parsing/decryption needs no manifest-first arrival; authorization still needs the complete signed image.

2. **Simplicity before packing:** UF2's sector/address conventions favor predictable USB parsing over minimal padding. Flash, cryptography and transport still determine speed; other transports may favor different trade-offs.

3. **Constrained storage:** boards lacking full-image RAM/spare flash may check and provisionally write one complete block at a time. Destructive updates need independent recovery. [Section 8](#8-receiver-behavior) permits, but does not require, immediate processing.

### 1.2 Implementation choices (informative)

Encodings and authentication invariants are fixed; mechanisms are not:

| Fixed by this profile | Chosen by the implementation |
| --- | --- |
| Block/manifest layout, canonical encoding and cryptographic inputs | Delivery transport, APIs, tasks and crypto backend |
| Protected bounds and validation before unsafe reads/writes | Buffer allocation and layout within those bounds |
| Complete image verification before eligibility and on every boot | Buffer-first, staged, incremental or combined processing |
| Safe failure and durable association of image and manifest | Storage mapping, slots, journals and commit records |
| Original-block duplicate identity during collection | Original-byte comparison, fingerprints or qualifying readback |
| One package-key derivation per session that processes encrypted content | Software or hardware key storage. [Section 7.2](#72-independent-block-encryption) explains why this is a deliberate exception to the freedom of mechanism |

The procedures and states in this document describe dependencies, not required code structure. Scheduling, combined steps, allocation and storage layout are free as long as every check and ordering constraint holds.

## 2. Conventions

Requirement words MUST, MUST NOT, SHOULD and MAY are interpreted according to BCP 14 ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119.html) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174.html)) only when written in uppercase.

Classify before validating. [Closed-state input](#82-sessions) is ignored, not accepted as firmware; retained work still requires validation.

- `u32` is an unsigned 4-byte little-endian integer, as in UF2.
- `u64` is an unsigned 8-byte little-endian integer.
- `bytes[n]` means n bytes in shown storage/hash order. Magic, names, salts, digests and tags are byte strings; key IDs are u32. Nonces are constructed locally; signatures contain two big-endian integers ([section 7](#7-cryptographic-construction)).
- `x[a..b]` means bytes a to b of `x`, inclusive; `||` means concatenation. Quoted strings represent ASCII bytes without a terminator.
- Reserved fields and flag bits MUST be zero and MUST be rejected if nonzero.
- Reject undefined values; no metadata extension or algorithm negotiation exists.
- **Ignore:** discard unrelated/closed-state input without error or state change.
- **Reject:** report a failed format, association, policy, crypto or storage check and fail the uncommitted session.
- **Drop and report:** discard Failed-state input without processing/candidate changes; report the existing failure.

Terms:

- **Plaintext image:** all included bytes/addresses authorized together by one manifest, possibly discontinuous.
- **Region:** a maximal nonempty run of adjacent included bytes, separated from others by gaps.
- **Region table:** the signed address-ordered list of R entries `(S_j, L_j, D_j)`, for j = 0 ... R - 1: start, nonzero length and plaintext SHA-256 digest.
- **Block number b:** global index 0 ... T - 1 of either type; T = F manifest fragments + N image chunks.
- **Image map:** the image blocks taken in `blockNo` order, each recorded as `(b_i, A_i, U_i)`. Their addresses must increase without overlap (section 5). The image ordinal i = 1 ... N is only a position in this list, never a nonce index. Chunk boundaries need not survive installation, but the signed regions must be covered exactly.
- **Manifest length M:** `120 + 40 x R` useful serialized bytes, addressed by fragment offsets.
- **Included length L:** sum of signed region lengths; B is the first region's start. L/B/N are derived, not separate signed fields.
- **Stored content (wire content):** useful plaintext/ciphertext in a transport block, excluding padding/salt/tag. It does not describe platform-encrypted physical storage.
- **Encryption master key K_master:** a provisioned 32-byte secret used only as HKDF input for this profile, never directly as an AES-GCM key.
- **Package salt:** fresh 16-byte value per encryption run, repeated in encrypted blocks; zero placeholder in plaintext blocks.
- **Package key K_pkg:** the 32-byte AES-GCM key derived from K_master and the package salt under section 7.2.
- **Stored chunk:** an image block's wire content.
- **Signed-only package:** every block carries plaintext; authentication is still mandatory.
- **Mixed package:** some blocks carry ciphertext and others carry plaintext.
- **Fully encrypted package:** all useful content encrypted, including manifest; headers remain clear.
- **Producer:** the tool that builds and signs a package.
- **Receiver:** the device code that collects and verifies an update. The **loader** checks the installed image before starting it.
- **Session:** collection of blocks for one package.
- **Received block:** transport-checked and retained as original bytes or processed content plus conflict metadata; receipt alone is not cryptographic validity.
- **Processed chunk:** block-checked image plaintext successfully stored, including GCM verification if encrypted.
- **Processed manifest fragment:** likewise checked/stored exact manifest slice, not necessarily a verified complete signature.
- **Candidate:** provisional logical plaintext image in staging/application storage, possibly encrypted physically; ineligible until verified commit.
- **Boot eligibility:** platform state allowing a verified image to be considered for boot, never replacing per-boot checks.

## 3. UF2-derived transport profile

SUF2 inherits [UF2's outer layout](https://github.com/microsoft/uf2#file-format): 32-byte header, 476-byte `data` and four-byte end magic, totaling 512 bytes. Header fields are little-endian u32. Field names, offsets and sizes are unchanged; `magicStart0` MUST be `0x32465553`, the four ASCII bytes `SUF2` (53 55 46 32), without a newline. Second/end magic values remain UF2's.

Standard UF2 parsers/loaders do not recognize this framing. Magic identifies the format, not authentic firmware. Table offsets are from the complete block's start; sizes are bytes.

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

Classification checks all three magic values and the target family under [section 8.1](#81-sector-classification-and-block-processing).

### Flags

Producers MUST set the outer header's `flags` to `0x00002001`, consisting only of:

- `0x00000001` - **not main flash:** the block's payload is not raw firmware to write directly to main flash.
- `0x00002000` - **familyID present:** the header field at offset 28 contains the family identifier.

Other outer flag bits are forbidden. These flags are separate from payload transport flags, which select type and encryption.

The `not main flash` safeguard neither restores standard UF2 recognition nor authenticates content.

### Family ID

Producers MUST use the ordinary UF2 target-MCU `familyID` in every block and the signed manifest. There is no SUF2-specific family ID; magic identifies the format and flags identify content type.

Receivers MUST ignore other families or a missing `familyID present` flag. Before authorization, signed familyID MUST match all collected blocks and protected target configuration; recheck it at boot. Family filtering does not replace signed product/address policy.

### Payload size

The 44-byte envelope leaves 432 useful bytes. Producers SHOULD use 256-byte image chunks where practical (300-byte declared payload), but other lengths are valid.

For either type, U MUST satisfy `1 <= U <= 432` and `payloadSize` MUST equal `4 x ceil((44 + U) / 4)`. Receivers MUST validate U before calculating and reject noncanonical declarations before retention/processing. Apply protected per-role limits under sections 5-6.

U describes a chunk or fragment, not necessarily the complete manifest. Lengths MAY differ. For example, U = 1, 256 and 432 declare payload sizes of 48, 300 and 476 bytes.

Every data byte after content MUST be zero, including outside the declaration. Padding carries no metadata and does not enlarge U; the block remains 512 bytes.

### SUF2 payload

The envelope is inside UF2 `data`, not outside the block. Extract useful plaintext rather than writing the envelope as firmware. Interpret `targetAddr` by type, never blockNo: image address or manifest offset.

Offsets below are relative to `data` at block byte 32. Content occupies U bytes at offset 44, followed by `432 - U` zero bytes. Salt supplies derivation/association, not signing authorization or a signed-only identifier.

| Offset | Size | Value |
| --- | --- | --- |
| 0 | 4 | Useful content length, U (`u32`); normally 256 |
| 4 | 4 | Transport flags (`u32`): 8/9 for plaintext/encrypted image; 10/11 for plaintext/encrypted manifest |
| 8 | 4 | Encryption master-key identifier (`u32`); unused zero placeholder for plaintext content |
| 12 | 16 | Package salt; repeated in every encrypted block, zero for plaintext content |
| 28 | 16 | Per-block GCM tag; zero for plaintext content |
| 44 | U | Manifest or stored image chunk |
| 44 + U | 432 - U | Zero padding; all bytes MUST be zero |

Receivers MUST reject nonzero padding before processing any content. Padding is not part of any hash or of GCM, and a block with U = 432 has none.

Salt remains clear for independent decryption. Construct the untransmitted nonce under section 7.2. The 16-byte salt takes the place of a transmitted nonce, so the envelope is 44 bytes and the physical block stays 512 bytes.

Manifest blocks carry slices of one exact signed manifest. Each may independently select encryption subject to policy. Authenticate encrypted slices before use; verify the signature only after exact assembly under [section 6.4](#64-future-manifest-fragmentation-informative).

**Manifest storage is a local choice.** Keep the provisional manifest and the installed manifest separate until the verified commit. For boot, retain the exact M manifest bytes, not the transport blocks. Retained length records MUST satisfy M_max, be consistent with R, and meet the local count policy.

Manifest `targetAddr` is a serialized byte offset, never a flash destination, even at zero. Validate offset/U before retention/decryption; exact coverage and duplicate rules are in sections 6.4 and 8.2.

Image `targetAddr` MUST identify its first useful plaintext byte under [section 5](#5-package-layout), regardless of encryption. Validate it and session association before applying the [local storage mapping](#83-storage-and-recovery-choices); it does not address the envelope or stored ciphertext.

### Transport flags

Transport flags encode type and encryption:

| Value | Block type | Content |
| --- | --- | --- |
| 8 (`0x08`) | Image | Plaintext |
| 9 (`0x09`) | Image | Encrypted |
| 10 (`0x0A`) | Manifest | Plaintext |
| 11 (`0x0B`) | Manifest | Encrypted |

Require exactly 8/9/10/11: bit 3 is the discriminator, bit 1 the type, bit 0 encryption; all other bits MUST be zero. Reject earlier values 0/1, 2/3, 4/5 and 6/7 before processing, including image-first delivery. Flags do not negotiate extensions.

Either type may occupy index zero. Both share global numbering; restarting by type is forbidden because it repeats deterministic nonces.

Plaintext blocks MUST have zero key ID/salt/tag and MUST NOT trigger key lookup or derivation.

Encrypted blocks MUST select a provisioned nonzero master-key ID, common package salt and individual tag. Reject key ID zero before lookup/derivation, without plaintext fallback.

Transport fields are not signed; GCM AAD binds full typed flags.

## 4. Package association

A session collects one update. Producers MUST NOT interleave blocks from different updates, and a new update starts only after a [local reset](#82-sessions). SUF2 has no signed identifier for an image. The salt ties together the blocks of one encryption run, but it does not identify a particular signed manifest.

All blocks in a session MUST agree on `familyID` and `numBlocks`. They MAY differ in type and in whether they are encrypted. The signed family is matched as described in section 3.

The first encrypted block the receiver retains fixes the session's master-key ID, which MUST be nonzero, and its salt. Every later encrypted block MUST match both before it is processed. Plaintext blocks carry only zero placeholders, so they can neither set nor change that choice. Record whether a salt has been set separately from its value, because an all-zero salt is a legal random value. [Section 7.2](#72-independent-block-encryption) covers the key's lifetime.

Receiving a block and processing it are separate events, and the receiver tracks them separately. F and N come from the types of the blocks received, not from any signed field. A conflicting duplicate or a conflicting count fails the session; a receiver never replaces a block at an index or changes its type. Sections 5 to 9 add the final checks of coverage and digests.

Mixing blocks from different signed-only packages, or from different encryption runs by someone holding the master key, may get past the early checks. Such a package still fails: missing or extra ranges break coverage, and substituted bytes break the signed digests. Magic values, labels and valid tags never show that reception is complete. Before the manifest arrives, a receiver may make only bounded provisional writes, and in destructive recovery those writes can already affect the candidate.

## 5. Package layout

An image contains L bytes in R nonempty regions. The format sets no small limit on R. Producers MUST preserve all included bytes/addresses and reject overlaps, even identical ones. They MUST NOT silently rebase, discard or fill gaps. Explicit fill creates included bytes; report unsupported target limits rather than changing the image to fit.

Producers MUST merge adjacent bytes into maximal address-ordered regions, then split each into contiguous 1-432-byte chunks without spanning gaps. The 256-byte recommendation does not impose a grid: mixed lengths are valid, including adjacent short chunks.

N is the actual image-chunk count, not signed or inferred from L. With 256-byte splitting, N is the sum of `ceil(region length / 256)` over all regions. Both L and N MUST be nonzero. Re-splitting unchanged regions preserves their digests/signing authorization.

Number all T = F + N blocks from 0 to T - 1 without gaps or reused indices. Both F and N MUST be nonzero. Select the image blocks and order them by `blockNo`; their address ranges MUST then increase without overlap. Do not sort by address to repair a package whose block numbers break this rule: reject it. Manifest blocks do not take part in this ordering, and manifest offsets need not follow index order.

Receivers MUST build the image map from each block's own `targetAddr` and U, even before the manifest arrives. They MUST NOT infer a common base address by subtracting a chunk-index offset.

| blockNo | targetAddr | Canonical content | Useful bytes |
| --- | --- | --- | --- |
| Any manifest index b | O_b (manifest offset) | Manifest bytes at O_b | U_b, from 1 to 432 |
| Image index b_i, i = 1 ... N | A_i | Image-typed plaintext chunk P_i | U_i, from 1 to 432 |

`numBlocks` MUST equal T and fit u32. In image-index order:

- Every U_i MUST be from 1 to 432.
- A_1 MUST equal S_0, the first signed region's start.
- A_(i+1) MUST be at least A_i + U_i; reject overlaps/out-of-order addresses. Equality means adjacency; a larger value means an excluded gap, permitted even after a short non-final chunk.
- Each chunk MUST lie wholly in one signed region: no gap crossing, omitted signed bytes or extra bytes.
- Each region's chunks MUST cover S_j ... S_j + L_j - 1 exactly, meeting without gaps/overlaps. Sum U_i MUST equal L.
- All global indices MUST be received and every block processed. Exact manifest/image coverage is required; matching digests over pre-existing bytes cannot replace missing reception.

Apply section 3's padding rules. Reject any observable ordering, overlap or canonicality conflict; deferred checks MUST finish before authorization.

A_i and last useful address A_i + U_i - 1 MUST fit u32. Use checked/wider arithmetic for ends, sums and counts; no wraparound. Sparse address span is neither image length nor storage size.

Before manifest verification, enforce these protected limits:

- Bound T = numBlocks by block/metadata capacity. Unseen types are unknown; do not infer N = T - 1.
- Count unique image blocks/bytes against image-chunk and included-byte limits; duplicates do not increase either. The checked byte sum MUST eventually equal L, with N <= L <= 432 x N once all types are known.
- Bound manifest count, ranges and unique coverage independently under section 6.4.
- Before plaintext writes, each image range and candidate mapping MUST fit protected address/storage policy. Never infer span-sized allocation or gap writes. These checks remain provisional until signed policy, exact coverage and all digests pass.

Receivers MAY choose separate capacities, C for image chunks and C_manifest for manifest fragments, each between 1 and 432 bytes. Document both and reject oversized input before decryption/plaintext storage. Manifest storage must support M_max, but need not be RAM. A shared decryption buffer covers max(C, C_manifest), not the complete manifest.

**Example:** 257 bytes at `0x08000000` and 12 at `0x1FFF0000` give R = 2, M = 200, L = 269. With 256-byte splitting, N = 3 and the package is four blocks (2,048 bytes), without gap filling. This receiver accepts the two regions, has M_max = 280 bytes, C = 256 and 256-byte staging slots at `0x20000000`:

| Block | Useful content | targetAddr | Example staging address |
| --- | --- | --- | --- |
| 0 | 200-byte manifest (manifest type) | `0` | Bootloader-selected manifest buffer |
| 1 | 256 image bytes (image type) | `0x08000000` | `0x20000000` |
| 2 | 1 image byte (image type) | `0x08000100` | `0x20000100` |
| 3 | 12 image bytes (image type) | `0x1FFF0000` | `0x20000200` |

Blocks 0, 1, 2 and 3 declare payload sizes of 244, 300, 48 and 56 bytes. Block 2 has three zero bytes inside its declared payload for alignment and 428 outside it. Blocks 0, 1 and 3 have 232, 176 and 420 zero bytes outside their declared payloads. Encryption changes no lengths or addresses.

This example's manifest-at-zero layout permits image slot offset 256 x (i - 1), requiring 768 bytes. It is not a general mapping rule. Slot tails are excluded; staging addresses are local, not signed destinations.

For the sparse image above, using chunks of 257 and 12 bytes instead gives N = 2 and a 1,536-byte package. That needs a larger chunk capacity and a different mapping than the slots shown. The signed bytes may stay unchanged, but the counts and numbering must be rebuilt and, if the package is encrypted, every encrypted block must be rebuilt under a fresh salt and a new K_pkg. Never reuse ciphertext under a changed AAD.

**Example with a fragmented manifest.** One region of 300 bytes at `0x08000000` gives R = 1 and M = 160. A receiver with C = 256 and C_manifest = 80 needs two manifest fragments and two image chunks of 256 and 44 bytes, so T = 4. The producer interleaves the blocks and numbers them in this order:

| Block | Type | targetAddr | Useful bytes | Declared payload size |
| --- | --- | --- | --- | --- |
| 0 | Image | `0x08000000` | 256 | 300 |
| 1 | Manifest | `80` | 80 (manifest bytes 80 to 159) | 124 |
| 2 | Image | `0x08000100` | 44 | 88 |
| 3 | Manifest | `0` | 80 (manifest bytes 0 to 79) | 124 |

The image chunks cover 300 bytes exactly, and the second starts at `0x08000000` plus 256. The two fragments cover manifest bytes 0 to 159 exactly. The image blocks, taken in `blockNo` order (0 then 2), have increasing addresses, and the interleaved manifest blocks do not affect that order. The manifest fragments are placed by their offsets, not by their block numbers. Each block's nonce comes from its global number 0, 1, 2 or 3, never from a per-type count. A receiver accepts these blocks in any order but verifies the signature only after both fragments are present.

Package size is 512 x (F + N), about twice included size with a small manifest/full 256-byte chunks. Short chunks/fragments increase overhead; larger chunks reduce it; gaps add none. Platforms must handle their own flash alignment. See [the rationale](../why-suf2.md#why-use-uf2).

Producers SHOULD emit ascending indices; receivers MUST accept any arrival order, including highest first. Delivery order never establishes image order.

## 6. Manifest

The manifest is a 56-byte header, R used 40-byte entries and a 64-byte signature: M = `120 + 40 x R`, R >= 1. Omit unused entries. The format does not limit a manifest to one transport block or to a few regions.

**Encoding bound:** R and every manifest byte offset must fit u32; require M <= 0x100000000 using wider arithmetic, hence R <= 107,374,179. This is not a resource recommendation.

**Count acceptance is local policy.** R is the actual signed count in the file. An expected count, R_expected, belongs to local configuration, not the manifest. SUF2 does not prescribe its value or comparison rule: a system may accept an exact count, several counts or any count within its resource limits. Receivers MUST enforce their configured count and section policies before authorization and at boot.

**Bounded storage:** before reception, receivers MUST establish a protected maximum serialized manifest length, M_max, and fragment/metadata limits from local configuration. M_max also applies at boot; incoming or retained metadata MUST NOT set or raise it. The format does not prescribe how to derive this capacity from count policy or how to allocate/store the manifest. Require exact M and M <= M_max before using table/signature offsets.

For R = 1, 2, 3 and 4, M is 160, 200, 240 and 280 bytes. A 280-byte capacity can hold any of these; local policy decides which counts are accepted. R = 5, 6 and 7 gives 320, 360 and 400 bytes, still fitting one block; R = 8 gives 440 and needs fragmentation. Larger manifests need matching target capacity and policy.

Offsets/sizes below describe the complete plaintext manifest, not individual fragments.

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

- Validate R/M bounds and exact length before table/signature offsets.
- Enforce signed family matching under section 3. Encryption/re-chunking MUST NOT change it; changing signed metadata requires new signing. A family label does not prove instruction-set/board compatibility: local image, entry and address policy still applies.
- Region starts and lengths MUST fit u32, and each last included address `S_j + L_j - 1` MUST fit u32. Use wider arithmetic for exclusive ends and sums.
- Entries MUST be maximal, nonempty and address ordered: require `S_(j+1) > S_j + L_j`; reject overlaps, disorder and adjacency.
- B and L are derived from the region table, not duplicated in the manifest. Neither B nor any region start is an entry point or staging base. The table does not authorize gap bytes.
- Require `R <= N <= L <= 432 x N` with wider arithmetic and exact section-5 coverage. N is not signed.
- Validate product/creator encodings, product policy, included length, chunk limits and every signed range. The platform separately validates its application entry mechanism.
- Protected section policy MAY require expected starts, permitted lengths or exact sizes; document their mapping for accepted counts. Bounds never replace signature, coverage or digest checks.
- There are no reserved manifest bytes in this layout. Do not append unused entries, arbitrary metadata or padding before the signature.

A plaintext manifest lets an observer confirm a guess about the firmware's content by comparing digests. Encrypting the whole manifest hides its serialized bytes but not the clear block headers, and encrypting only some fragments hides only those fragments. The image blocks still reveal the regions and the included length.

The exact retained manifest MUST be recoverable as plaintext for boot verification. Its physical storage MAY be encrypted under [section 8.3](#83-storage-and-recovery-choices).

Family and key labels, addresses and counts stay in the clear and let an observer correlate packages, so manifest encryption does not make traffic anonymous.

### 6.1 Identifiers

- **Product name:** a vendor-assigned stable product code, not a marketing label or digest.
  - Encode 0-12 printable ASCII bytes (`0x20` to `0x7E`), zero-padding shorter names. All bytes after the first null MUST be zero; a full-width name needs no terminator. Empty is 12 zeros, subject to ordinary name policy, never a wildcard.
  - Producers MUST reject overlength, null/control/non-ASCII input without truncation, trimming or case changes.
  - Receivers MUST bound reads to 12 bytes and compare the entire canonical field case-sensitively; spaces matter. Never use unbounded C strings. `SENSOR-A` is eight signed ASCII bytes plus four zeros.
- **Signing-key identifier:** provisioned P-256 public-key selector, not a key hash. Package-carried keys are never trusted.
- **Encryption master-key identifier:** transport-only selector for provisioned 32-byte K_master, not a directly provisioned AES-GCM key. Plaintext blocks cannot select it; devices sharing a master use the same ID.

Both identifiers are `u32` values from 1 to `0xFFFFFFFF` assigned during provisioning. They are labels, not key material. Zero is reserved for the placeholder in plaintext blocks, so producers and provisioning tools MUST reject a zero assignment and any invalid input before encoding, without truncating or wrapping it.

The mapping from identifier to key MUST be protected, provisioned and consistent with the producer's assignments. Identifiers MUST be unique within the signing-key namespace and within the master-key namespace; the same number may appear once in each. A receiver MUST reject a duplicate or unknown identifier. It MUST NOT fall back to the first match, a default key or an unsigned path. Every device that receives the same signed package must map its signing identifier to the same authorized key.

Changing a signing identifier requires new signing. Changing an encryption label or its inputs follows the fresh-run rules in section 7.2. Relabeling a master key does not make it safe to reuse a salt under the same actual key.

### 6.2 Informational creation metadata

Timestamp is u64 Unix seconds since `1970-01-01T00:00:00Z`; zero means unknown/omitted. It is producer information, not trusted time, rollback state or freshness.

Creator is 0-15 printable ASCII characters in a 16-byte null-terminated field, zero after the first null; empty is 16 zeros. Producers MUST reject overlong/null/control/non-ASCII input without truncating, trimming or changing case. Receivers MUST validate within 16 bytes.

Both fields are signed labels, not proof of build time or authenticated identity. They MUST NOT select keys, alter policy, authorize people or bypass checks. Avoid personal information: plaintext manifests expose it. Zero/empty values need no identity fallback.

### 6.3 Signed security version

security_version is signed u32 in 0 ... `0xFFFFFFFF`; zero is a valid initial value, not absence. Producers MUST validate without truncation/wrap or inference from creator/timestamp. Changes require new signing and, for encrypted output, a fresh run.

This product security counter is not format/semantic version or wall-clock time. SUF2 defines no minimum, advancement, protected counter storage or rollback algorithm; older correctly signed images remain acceptable without separate policy.

Platform rollback policy MAY use it only after signature verification. Such policy needs protected state, interruption/recovery rules and install/boot enforcement; metadata cannot set/relax it. Retain the exact signed field so introducing policy needs no format change.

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

The signature covers manifest metadata and each region's address, length and plaintext digest, not transport encryption/chunking. There is no ciphertext digest or whole-image GCM.

- **Region digest D_j** = SHA-256 of exactly the L_j plaintext bytes in region j, in increasing address order starting at S_j.
- **Signed message** = `"SUF2-REGION-MANIFEST"` || `0x00` || manifest[0..M - 65].
- **Signature** = ECDSA P-256 with SHA-256 over the signed message.

Digests cover raw plaintext only, excluding domain/descriptor/header/nonce/tag/padding/gap bytes. The signed table binds addresses/lengths. Neither concatenated-region hashing nor the earlier `SUF2-MAPPED-IMAGE` descriptor stream is valid.

Sign the exact serialized header/entries, excluding only the final 64-byte signature: `77 + 40 x R` bytes (117/157/197/237 for R = 1 ... 4). The signature MUST cover this complete message. Signing only the region digests is not permitted, and neither are re-encoding the message nor deriving it from fragment boundaries.

Re-chunking may change N, not the signed manifest/digests. Exact reception coverage remains mandatory. Changing any signed metadata, address, length or digest requires new signing.

Validate table, bounds and storage mapping before hashing each region's exact signed length from actual plaintext storage. SHA-256 contexts may be reused serially. Storage encryption changes no digest input; final-address boot needs no transport map.

The message is hashed exactly once with SHA-256. An API that hashes its input receives the complete signed message. An API that takes a prehashed value receives the SHA-256 of that same message. Hashing the message twice is not permitted. Store `r || s` as two 32-byte big-endian integers.

For P-256 order n (`0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551`), require 1 <= r <= n - 1 and 1 <= s <= (n - 1) / 2. Producers MUST normalize larger s to n - s; verifiers MUST reject out-of-range/high-S values.

### 7.2 Independent block encryption

**Derivation:** provision uniformly random 32-byte K_master dedicated to this profile; it MUST NOT serve as an AES-GCM key or another protocol's key. Generate a fresh 16-byte CSPRNG salt per run. Use [RFC 5869 HKDF](https://www.rfc-editor.org/rfc/rfc5869.html), SHA-256, both Extract and Expand:

```text
PRK   = HKDF-Extract(salt = package_salt, IKM = K_master)
K_pkg = HKDF-Expand(PRK, info = "SUF2-PACKAGE-AEAD-v1", L = 32)
nonce = u32(blockNo) || bytes[8] of zero
```

Info is 20 ASCII bytes, no terminator; K_pkg is 32 bytes. Nonce is 12 bytes: actual global blockNo little-endian plus eight zeros, never transmitted. Producers and receivers MUST NOT substitute image ordinals, slots or per-type numbering.

**Receiver key handling.** A receiver MUST bind the master-key ID and salt when it first retains an encrypted block, and MUST derive K_pkg exactly once, when it first processes an encrypted block. It then uses that same key for every later block and every duplicate check, whether the key lives in software or in hardware. A receiver that buffers blocks may postpone the derivation. A session of plaintext blocks derives nothing.

An encrypted block whose ID or salt differs from the bound values MUST be rejected without deriving another key. Plaintext blocks never change the bound values. If derivation fails, or the key is missing or invalid when it is needed, the session MUST fail and report the cause. The receiver MUST NOT quietly derive the key again.

A receiver MAY erase K_pkg as soon as it no longer needs it: after collection closes and every retained encrypted block has been processed, or immediately when the session enters Failed. It MUST keep the derivation marker, the Failed or closed state and the bound ID and salt until local reset, so that erasing the key can never lead to a second derivation or to resumed processing. A reset discards the key, the selection and the marker.

HKDF itself does not require deriving the key exactly once. SUF2 requires it so that a receiver's key work is predictable. The bound master-key ID and salt already stop the encryption context from changing mid-session; the single derivation adds a simple, testable rule on top. It is the one deliberate exception, listed in [section 1.2](#12-implementation-choices-informative), to the freedom of implementation.

For encrypted block b = `blockNo` with useful length U:

- **AAD** = `"SUF2-PACKAGE-BLOCK-AEAD"` || `0x00` || `u32(familyID)` || `u32(transport flags)` || `u32(encryption master-key identifier)` || `u32(numBlocks)` || `u32(b)` || `u32(targetAddr)` || `u32(U)` || `package_salt`.
- For a manifest fragment at global index b, encrypt exactly manifest[O_b..O_b + U - 1], including any signature bytes in that slice. Set `targetAddr = O_b`.
- For image ordinal i at global index b_i, encrypt exactly P_i, the U_i plaintext bytes at A_i. Use b_i, not i, as the nonce index. Do not encrypt gaps or slot padding.
- Use AES-256-GCM with K_pkg, the constructed nonce and AAD to produce U ciphertext bytes and a 16-byte tag.
- Repeat package_salt in every encrypted block, place tag and ciphertext at the offsets in [section 3](#3-uf2-derived-transport-profile), then zero-pad the stored content.

AAD is exactly 68 bytes: 23 domain bytes, one zero byte, seven little-endian u32 fields and the 16-byte salt. Flags bind type; targetAddr binds address/offset. `payloadSize` follows authenticated U but is not itself in AAD. Derivation needs no manifest.

Before derivation/decryption, apply available type/index/range/U/association checks; manifest-dependent checks follow authenticated assembly. AAD binds claims, not a unique signed image. Earlier `SUF2-CHUNK-AEAD`, `SUF2-BLOCK-AEAD`, `SUF2-MAPPED-BLOCK-AEAD` and `SUF2-REGION-BLOCK-AEAD` domains MUST NOT replace this domain.

Receivers MUST verify tags before plaintext storage, manifest parsing or release outside bounded decryption buffers. Pre-verification library output is untrusted and MUST NOT escape.

Master-key holders can produce tags, not signing authorization. Individual image chunks have no signature of their own. In both transport modes they remain provisional until manifest verification, policy, exact coverage and every digest pass.

**Fresh runs.** Each encryption run MUST use a new, independently generated 16-byte CSPRNG salt. Producers MUST NOT deliberately reuse a salt under the same actual master key, MUST NOT accept user-supplied salts or nonces, and MUST encrypt each selected index only once per run. If encryption fails, discard the run and start again with a fresh salt.

Exact copies/retransmissions need no new salt or encryption. Changed content, signature, coverage, chunking, key label or authenticated header requires fresh salt and rebuilding every encrypted block, even when signing is reusable.

**Residual risk.** A repeated salt under the same master key repeats K_pkg and the whole nonce sequence. Random generation cannot rule this out completely. For q independent runs under one master key, the collision probability is approximately `q x (q - 1) / 2^129` while it is small; 2^32 runs give about 2^-65. Deployments must assess this at fleet scale and depend on CSPRNG quality and master-key protection. A per-process or local counter does not replace the shared requirement. Receivers cannot prove freshness, and a salt provides neither replay protection nor a unique image identity.

**Limits.** SUF2 needs no shared invocation ledger. Each derived key uses deterministic 96-bit nonces with distinct 32-bit indices bounded by numBlocks; counters MUST NOT wrap. [NIST SP 800-38D sections 8.2.1/8.3](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf) distinguish this construction. Key/nonce uniqueness, GCM data/forgery limits and aggregate salt risk still apply; usage is not unlimited.

Example: 1 MiB at 256-byte splitting plus one manifest uses 4,097 blocks. Assigning manifest zero/images 1 ... 4,096 uses those nonce indices; other numbering is valid. Distribution requires no additional encryption.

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

1. Ignore a block whose outer magic differs, including standard UF2 magic `0x0A324655` with a matching family.
2. Ignore a block that lacks the `familyID present` flag or names another family. Such blocks MUST NOT start, change or fail a session.
3. Apply the [session-state rules](#82-sessions) before any validation. Input that arrives after collection has closed cannot change retained data or results.
4. With no session, or while collecting, check the transport fields, the local bounds and the session association. A failure puts the session in the Failed state and reports its cause.

A receiver MUST NOT fall back to accepting plain UF2 as authorized firmware.

**Buffering:** before retention, check layout, type, global index/count, role-specific ranges/U, padding, bounds and association under sections 3-6. No decryption/signature check is required yet. Buffering MUST NOT modify eligible applications, loader, keys, policy or installed-manifest storage.

**Storing plaintext.** Before storing an image chunk's plaintext, the receiver MUST:

1. Recheck transport, range, known ordering/coverage and candidate mapping against protected address, byte, chunk, metadata and storage limits using checked arithmetic. If the manifest is verified, require containment in one signed region. Buffered input is still untrusted.
2. Apply [encryption policy](#93-encryption-policy), canonical placeholders and [key-cache/GCM rules](#72-independent-block-encryption) before plaintext release. Reject encrypted zero ID without lookup; plaintext cannot derive/change keys.
3. Keep the destination ineligible while modifying it under [section 8.3](#83-storage-and-recovery-choices).
4. Store only U_i bytes and associate `(b_i, A_i, U_i)` with validated storage. Direct writes use A_i. Global slots may reserve S x T at offset S x b_i, leaving manifest indices unused; compact mappings MAY assign stable image-only slots. Validate offsets/capacity and preserve earlier chunks, gaps/protected state during aligned flash operations. Storage indices never determine nonces.

**Timing:** processing MAY precede manifest arrival or wait for manifest/full collection.

**Manifest:** enforce policy/GCM before parsing or storing each encrypted plaintext slice; assemble under section 6.4. Original ciphertext MAY remain buffered. Signature verification MAY wait until [section 9.1](#91-candidate-verification-and-commit), but MUST precede authorized copying/eligibility, regardless of earlier provisional writes.

### 8.2 Sessions

Use protected byte/block/map/storage limits and checked arithmetic. Require 2 <= `numBlocks` <= local block limit and `blockNo` < numBlocks. Retain bounded descriptors/conflict metadata for complete map validation; sparse span MUST NOT size buffers/completeness.

States are logical, not API names. Track receipt separately from processing; buffered ciphertext may be received but not decrypted/written.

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

**Error precedence:** ignore only new closed-state traffic. Retained-work, verification or commit failures still enter Failed and report before commit; boot failures still enter trusted recovery without execution.

**Collection duplicates:** identity covers all original 512 bytes, including salt/tag/padding, not just plaintext. Closed states do not classify duplicates.

Receivers MAY combine retained originals, per-block SHA-256 fingerprints and qualifying readback below. Every method MUST preserve full original identity, even after ciphertext is discarded.

GCM tags MUST NOT serve as sole duplicate fingerprints: changed ciphertext can carry the old tag, and master-key holders can construct different valid ciphertexts with equal tags. Canonical sizing does not remove these conflicts.

**Authenticated readback (optional):** replace originals/fingerprints only for successfully processed originals, including transport/association checks and GCM if encrypted. Preserve exact original plaintext, descriptors and context unchanged/readable. This proves duplication, not image authorization.

For a repeated index, the receiver MUST:

1. Validate framing, sizing, placeholders and padding. Match original family/count/index, address/offset, U, full flags, key ID/salt. Originally plaintext means canonical zeros, not the encrypted session selection. Equal U implies equal `payloadSize`.
2. Reverify encrypted tags with cached K_pkg and original nonce/AAD before comparison, without derivation or plaintext release. Plaintext requires zero key/salt/tag without lookup.
3. Compare original U bytes through the original validated mapping, never incoming-header destinations/lengths. Manifest slices include exact signature bytes, not re-encoded fields. Encrypted storage must expose unchanged original plaintext.
4. Accept identity only on complete equality; otherwise fail collection. Receivers MUST NOT rewrite bytes/descriptors or advance receipt/processing completeness.

Fixed key/nonce/AAD/plaintext uniquely determines GCM ciphertext/tag. Successful repeat authentication plus equal original context/plaintext and canonical framing proves full equality. Equal-tag different ciphertexts fail plaintext comparison.

Receivers MUST NOT force buffered-block processing for duplicate comparison: use originals/fingerprints until readback qualifies. Preserve evidence before storage/view reuse or refuse the change. Missing evidence is an error; changed bytes cannot reconstruct the original.

Closure permits duplicate-only evidence release, not data needed for deferred work, coverage, copying or recovery. Key cleanup follows section 7.2.

Required read/storage failures MUST fail uncommitted sessions. Every Failed transition MUST report its cause through documented status/errors. Old-image preservation follows [section 8.3](#83-storage-and-recovery-choices); metadata sizing follows [section 8.4](#84-resource-estimates-informative).

Local resets are disconnect, re-enumeration, reboot, timeout or local command, never package-triggered. Closing/timing out cannot authorize incomplete reception.

**No resumed reception:** reset discards completeness/in-memory authorization. New sessions MUST receive every block again; old bytes need not be erased, but MUST NOT count as received. Installation recovery from a complete candidate is separate under section 8.3.

### 8.3 Storage and recovery choices

Processing time and destination layout are independent choices.

Local policy MAY allow direct writes or candidate mappings; unchecked addresses MUST NOT select destinations. **Mapping is not relocation:** before execution, platforms MUST expose every verified region at its authenticated address, through copying or a mapping preserving checked bytes.

Gaps request no erase/program/fill/hash operation. If flash units cross included/excluded bytes, receivers MUST preserve excluded bytes or reject before destructive writes. Special regions, including configuration words/boot flash, need explicit protected authorization, legal programming and stable readback; signatures alone grant none.

Verified boot MUST cover executable application bytes and boot-critical stored firmware data with this image or an independently trusted mechanism. Platforms MUST reject paths exposing unauthenticated executable gaps. Unmapped holes need no storage/reads.

Any strategy preserving verification/boot rules is permitted:

- **Separate staging:** verify staged plaintext, reverify immediately before destructive copying, then verify the destination before commit.
- **Inactive slot:** receive into an ineligible slot and verify it before commit.
- **Destructive recovery:** before overwrite, durably invalidate eligibility or ensure trusted boot rejects every incomplete state. Failure/reset may lose the old application; independent trusted recovery MUST survive.

After destructive writes, even a validly signed but wrong/incomplete package may cost the old application. Trusted recovery continues until a complete authorized image is installed.

No particular strategy, journal or old-image preservation is mandatory. Platforms MUST document strategy, flash limits and failure behavior. Before destructive writes, rejection MUST leave the installed application unchanged; afterward, independent recovery may be the only guarantee.

**At-rest encryption:** platforms MAY encrypt candidates, installed images and manifests independently, e.g. inline/XIP decryption or device-encrypted flash. Signed addresses, lengths, plaintext digests and manifest bytes remain unchanged.

Verification MUST read actual stored plaintext, including the installed decrypted execution view, not ciphertext or pre-storage input copies. Recover the exact M-byte serialized manifest for parsing/signature checks. Execution MUST use the verified view; protect mappings/decryption configuration against exposing unchecked bytes.

At-rest keys, algorithms, encodings and decryption are outside SUF2. Before eligibility, receivers MUST durably store image, manifest, destination association and required decryption state. Read/decryption failures MUST be reported and prevent authorization/boot; boot failure enters trusted recovery.

Metadata cannot weaken this policy. Eligibility records, manifests, maps, journals and slots are not trusted merely because reception began.

**Retained mapping:** exact signed manifest plus durable destination association supplies final-address boot ranges/digests; no transport map is needed.

Reception needs sufficient bounded metadata for type, index, range and storage mapping during assembly/staging, not a prescribed representation. Preserve/revalidate mappings needed for recovery; discard them after verified installation when final-address reads no longer need them.

**Installation recovery:** after [section 9.1](#91-candidate-verification-and-commit), steps 1-3, interrupted copying/commit MAY resume without retransmission. After reset, receivers MUST repeat [section 9.2](#92-boot-verification) on the complete candidate, validate recovery state/mapping and preserve the verified source. No transport reconstruction/completeness is needed; destination verification/commit still follows steps 4-5. Journals locate work, not authorization. Without a re-authenticatable complete candidate, require a fresh transfer.

### 8.4 Resource estimates (informative)

Examples use contiguous 64 KiB and 1 MiB images, 256-byte splitting (N = 256 and 4,096 respectively) and one manifest at zero (F = 1). Other layouts use actual F and N, not counts inferred from L:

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

Given original range/U descriptors and session context, two bits/block store type/encryption; `payloadSize` follows U. If type is already retained, readback adds one bit/block: 33/513 bytes here. Packing is optional, not a wire field or universal minimum.

These are separate costs, not required RAM allocations. Account additionally for processing progress, mappings, stable plaintext, crypto/decryption state, storage encryption, alignment and endurance. Unprocessed collection needs originals/fingerprints; buffered receivers need no redundant fingerprint array. Incremental metadata may reside outside RAM. See [sizing guidance](../implementers/design-guidelines.md#9-resource-planning).

## 9. Final and boot verification

### 9.1 Candidate verification and commit

After receiving every block, the receiver MUST finish deferred work:

1. Verify the manifest and reception description:
   - Require all T indices, with F >= 1 and N >= 1.
   - Process/assemble manifest under sections 8.1/6.4: policy/GCM before plaintext use, exact coverage before signature.
   - Check manifest-length/count bounds, both names, signature and protected product, count, region and section policies.
   - Match signed familyID to collected/protected family; apply separate security_version policy only after signature verification.
   - Validate image order/exact region coverage; totals alone are insufficient.
2. Process any buffered image blocks under [section 8.1](#81-sector-classification-and-block-processing).
3. Freeze the fully processed candidate/map. Through validated mappings/decryption, hash exactly L_j actual plaintext bytes per region, excluding gaps/slot tails; every D_j MUST match.
4. Before destructive copying, reverify and preserve the source; repeat manifest/policy/signature/image checks at the destination.
5. Durably retain exact M-byte signed manifest, recoverable plaintext view and destination association under [section 8.3](#83-storage-and-recovery-choices); commit eligibility last.

**Commit invariant:** eligibility MUST NOT become durable until every verified region and exact signed manifest are durably stored/associated with the verified destination, including across power loss. Platforms choose records/commit mechanisms.

All strategies MUST verify the final destination before commit; arrival-order/input-buffer hashes cannot verify later writes.

Verified plaintext, exact manifest and required mappings MUST remain unchanged through commit/use, including under storage encryption. Transit ciphertext may be discarded only subject to duplicate rules.

Failure forbids authorized commit, execution or export. Failed encryption MUST NOT fall back to signed-only processing.

### 9.2 Boot verification

Before **every application start**, obtain the exact M-byte retained manifest at its locally selected, destination-associated location. Physical storage MAY be encrypted under [section 8.3](#83-storage-and-recovery-choices):

1. Bound plaintext length by M_max before parsing. Require nonzero R within the encoding bound and exact M = 120 + 40 x R before offsets; enforce configured local count policy and check magic, both name encodings and sorted/maximal/nonempty regions. Ignore fragment boundaries.
2. Match signed familyID to protected target; check product, included length and every region against boot policy, including configured section constraints. Validate read ranges with wider arithmetic; creator/timestamp remain informational.
3. Verify with the provisioned signing key, including low-S. Only afterward apply separate security_version policy; SUF2 requires no rollback enforcement.
4. Hash exactly L_j installed plaintext bytes at S_j, decrypting if needed, excluding gaps/padding. Every D_j MUST match, with executable bytes matching the execution view; ciphertext hashing MUST NOT substitute.

Failure enters trusted recovery without application execution. Boot needs the signed region table, never an unverified replacement. It needs no transit ciphertext, flags, key IDs, master/package keys, salt, nonce, tag or reception map. Platform at-rest keys/state may still be needed. Transit-encryption policy applies only to reception; it is absent from signed metadata.

Keep checked bytes unchanged until execution; see [trust-chain.md](../reference/trust-chain.md#2-requirements-for-a-verified-boot-claim).

### 9.3 Encryption policy

The same signed manifest permits any encryption mixture; protected receiver policy independently selects accepted modes:

- **Optional encryption:** any mixture, including an encrypted manifest with plaintext images; encrypted blocks require GCM and every image requires final signature/digest checks.
- **Firmware encryption required:** reject plaintext images before writes, even before manifest arrival; manifest encryption is optional.
- **All-block encryption required:** every manifest fragment and image chunk must be encrypted, regardless of index; reject incompatible plaintext before use.
- **Plaintext transport only:** reject encryption even with a provisioned master key. Devices without master keys also cannot accept encrypted blocks.

Policy rejection MAY precede buffering or wait for processing, but MUST precede incompatible plaintext release/parsing/storage. Track every block's required coverage; one encrypted block never satisfies requirements on others.

Policy MUST be protected locally; package/producer settings cannot select or relax it.

Signing authorizes plaintext, not transport. Anyone holding plaintext/manifest can remove transit encryption; only receiver policy refuses it. Signing is always mandatory; partial encryption provides no confidentiality for plaintext portions.

## 10. Installation (informative)

For the required storage and recovery outcomes, see [section 8.3](#83-storage-and-recovery-choices). For practical flash-layout and resource choices, see [design-guidelines.md](../implementers/design-guidelines.md).

## 11. Releases and compatibility

SUF2 has no numeric format-version field. A first publication MUST record the frozen contract, including the per-block discriminator, and name the producers and receivers that implement it.

Any later incompatible change MUST be a new release with three properties:

- **Wire discrimination.** Old receivers must be able to recognize and reject the new framing before they write anything. A different first magic causes the block to be ignored. Flags work only at a location that old receivers check and that they already reject for unknown values. An accepted pattern MUST NOT be reused for an incompatible meaning. MCU family, manifest-only changes and release names cannot discriminate image-first input.
- **Domain separation.** Changed cryptography uses new domain strings.
- **Authenticated meaning.** If a change alters how the signed manifest bytes are interpreted, the new format MUST use a distinct signature domain or an authenticated format identifier. The outer magic and flags are not signed, so they cannot protect the meaning of signed bytes on their own. Without such a binding, a signature for one interpretation could be presented under another.

The current typed flags 8, 9, 10 and 11 make no promise of compatibility with earlier contiguous, mapped or untyped layouts. Receivers reject the earlier flag values 0 through 7 before any write, as [section 3](#transport-flags) requires, and ignore standard UF2 magic.

Receivers MUST reject recognized input that has an undefined layout or undefined values, instead of ignoring it. They MUST NOT infer a release, negotiate weaker checks or reinterpret an incompatible layout. Reserved bytes are neither a version mechanism nor an extension mechanism.

Changing encrypted transport requires rebuilding every encrypted block under a fresh salt. Updating the parser or relabeling a key is not enough.

## 12. Explicit non-features

SUF2 does not provide:

- anti-rollback enforcement or management of protected monotonic counters;
- timestamps as authorization;
- extensible tags or compression;
- independently versioned components or multi-package transactions;
- bootloader self-update;
- resumption of an interrupted reception;
- public-key recipient wrapping or any key distribution;
- encryption at rest.

Platform-managed encrypted storage is permitted under [section 8.3](#83-storage-and-recovery-choices), but its keys and mechanisms are not specified here. The signed `security_version` field is present but does not by itself enforce rollback protection. One authenticated image MAY contain several address regions, which share a single authorization and commit decision.

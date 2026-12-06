# SUF2 specification

SUF2 (Secured UF2) adds signed firmware authorization to UF2's file-copy update workflow. This document defines the
package format and the checks a receiver completes before treating an image as authorized firmware.

**This is a SUF2 file-format specification, not a bootloader architecture specification.** It defines the file's
meaning and the validation outcomes needed to use it as authorized firmware. Implementations choose their delivery
transport, buffering, scheduling, storage and software architecture. The platform supplies the trusted boot path and
enforces the checks.

### How SUF2 works

A producer packages one firmware image as 512-byte blocks. A signed manifest describes the product, target family,
security version and address regions. Each region has a length and SHA-256 digest. Every block identifies where its
content belongs, so blocks may arrive in any order.

The manifest may fit in one block or be split across several. Its fragments and the image chunks share a single
numbering of the whole package, and that number also selects the nonce when the package is encrypted.

Receiving data does not authorize it. A receiver may store candidate data during reception, but it can become eligible
to boot only after the complete manifest, local policy, exact image coverage and plaintext region digests have all
been verified. The loader repeats verification before every application start.

### Reading guide

| If you are... | Start here |
| --- | --- |
| Learning what SUF2 provides | [Scope and design choices](#1-scope) |
| Building a file producer | [Transport](#3-uf2-derived-transport-profile), [image layout](#5-package-layout), [manifest](#6-manifest), [cryptography](#7-cryptographic-construction) and the [byte-complete example](#74-byte-complete-example-informative) |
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

SUF2 defines wire encodings, cryptography and validation outcomes. Optional AES-256-GCM protects selected transit
content, including manifest fragments; digests always cover plaintext. Protected [receiver
policy](#93-encryption-policy) selects accepted encryption modes.

Platforms MAY encrypt storage independently under [section 8.3](#83-storage-and-recovery-choices); at-rest keys and
mechanisms are outside SUF2. The signed `security_version` lets a platform apply its own rollback policy. SUF2 itself
does not enforce rollback, distribute keys or resume an interrupted reception.

Receivers MAY buffer, stage encrypted blocks, process incrementally or combine strategies. Arrival order need not
determine processing order. Destinations may be staging, an inactive slot or destructive recovery.

All strategies MUST enforce bounds and authenticate encrypted plaintext before release. Before making an image
eligible, the receiver MUST verify its manifest, local policy, exact coverage and installed region digests. The loader
MUST verify the retained manifest and installed image on every boot.

See [trust-chain.md](../reference/trust-chain.md) for loader/key/policy protection,
[security-design.md](../security/security-design.md) for rationale, and
[design-guidelines.md](../implementers/design-guidelines.md) for implementation choices.

### 1.1 Design considerations (informative)

1. **Independent interpretation:** reordered/repeated filesystem writes require self-describing blocks.
   Parsing/decryption needs no manifest-first arrival; authorization still needs the complete signed image.

2. **Simplicity before packing:** UF2's sector/address conventions favor predictable USB parsing over minimal padding.
   Flash, cryptography and transport still determine speed; other transports may favor different trade-offs.

3. **Constrained storage:** boards lacking full-image RAM/spare flash may check and provisionally write one complete
   block at a time. Destructive updates need independent recovery. [Section 8](#8-receiver-behavior) permits, but does
   not require, immediate processing.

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

The procedures and states in this document describe dependencies, not required code structure. Scheduling, combined
steps, allocation and storage layout are free as long as every check and ordering constraint holds.

## 2. Conventions

Requirement words MUST, MUST NOT, SHOULD and MAY are interpreted according to BCP 14 ([RFC
2119](https://www.rfc-editor.org/rfc/rfc2119.html) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174.html)) only
when written in uppercase.

Classify before validating. [Closed-state input](#82-sessions) is ignored, not accepted as firmware; retained work
still requires validation.

- `u32` is an unsigned 4-byte little-endian integer, as in UF2.
- `u64` is an unsigned 8-byte little-endian integer.
- `bytes[n]` means n bytes in shown storage/hash order. Magic, names, salts, digests and tags are byte strings; key
  IDs are u32. Nonces are constructed locally; signatures contain two big-endian integers ([section
  7](#7-cryptographic-construction)).
- `x[a..b]` means bytes a to b of `x`, inclusive; `||` means concatenation. Quoted strings represent ASCII bytes
  without a terminator.
- Reserved fields and flag bits MUST be zero and MUST be rejected if nonzero.
- Reject undefined values; no metadata extension or algorithm negotiation exists.
- **Ignore:** discard unrelated/closed-state input without error or state change.
- **Reject:** report a failed format, association, policy, crypto or storage check and fail the uncommitted session.
- **Drop and report:** discard Failed-state input without processing/candidate changes; report the existing failure.

Terms:

- **Plaintext image:** all included bytes/addresses authorized together by one manifest, possibly discontinuous.
- **Region:** a maximal nonempty run of adjacent included bytes, separated from others by gaps.
- **Region table:** the signed address-ordered list of R entries `(S_j, L_j, D_j)`, for j = 0 ... R - 1: start,
  nonzero length and plaintext SHA-256 digest.
- **Block number b:** global index 0 ... T - 1 of either type; T = F manifest fragments + N image chunks.
- **Image map:** the image blocks taken in `blockNo` order, each recorded as `(b_i, A_i, U_i)`. Their addresses MUST
  increase without overlap (section 5). The image ordinal i = 1 ... N is only a position in this list, never a nonce
  index. Chunk boundaries need not survive installation, but the signed regions MUST be covered exactly.
- **Manifest length M:** `120 + 40 x R` useful serialized bytes, addressed by fragment offsets.
- **Included length L:** sum of signed region lengths; B is the first region's start. L/B/N are derived, not separate
  signed fields.
- **Stored content (wire content):** useful plaintext/ciphertext in a transport block, excluding padding/salt/tag. It
  does not describe platform-encrypted physical storage.
- **Encryption master key K_master:** a provisioned 32-byte secret used only as HKDF input for this profile, never
  directly as an AES-GCM key.
- **Package salt:** fresh 16-byte value per encryption run, repeated in encrypted blocks; zero placeholder in
  plaintext blocks.
- **Package key K_pkg:** the 32-byte AES-GCM key derived from K_master and the package salt under section 7.2.
- **Stored chunk:** an image block's wire content.
- **Signed-only package:** every block carries plaintext; authentication is still mandatory.
- **Mixed package:** some blocks carry ciphertext and others carry plaintext.
- **Fully encrypted package:** all useful content encrypted, including manifest; headers remain clear.
- **Producer:** the tool that builds and signs a package.
- **Receiver:** the device code that collects and verifies an update. The **loader** checks the installed image before
  starting it.
- **Session:** collection of blocks for one package.
- **Received block:** transport-checked and retained as original bytes or processed content plus conflict metadata;
  receipt alone is not cryptographic validity.
- **Processed chunk:** block-checked image plaintext successfully stored, including GCM verification if encrypted.
- **Processed manifest fragment:** likewise checked/stored exact manifest slice, not necessarily a verified complete
  signature.
- **Candidate:** provisional logical plaintext image in staging/application storage, possibly encrypted physically;
  ineligible until verified commit.
- **Boot eligibility:** platform state allowing a verified image to be considered for boot, never replacing per-boot
  checks.

## 3. UF2-derived transport profile

SUF2 inherits [UF2's outer layout](https://github.com/microsoft/uf2#file-format). Each block is 512 bytes: a 32-byte
header, 476 bytes of `data`, and a four-byte end magic. Header fields are little-endian u32. UF2 field names, offsets
and sizes remain unchanged. The first magic, `magicStart0`, MUST be `0x32465553`, the four ASCII bytes `SUF2` (53 55
46 32) without a newline. The second and end magic values remain the UF2 values.

Standard UF2 parsers and loaders do not recognize SUF2 framing. The magic identifies the format; it does not
authenticate firmware. The offsets in the table are measured from the start of the complete block, and sizes are in
bytes.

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

As described in [section 8.1](#81-sector-classification-and-block-processing), receivers classify a block using all
three magic values and its target family.

### Flags

Producers MUST set the outer header's `flags` field to `0x00002001`. It contains exactly these two bits:

- `0x00000001` - **not main flash:** the block's payload is not raw firmware to write directly to main flash.
- `0x00002000` - **familyID present:** the header field at offset 28 contains the family identifier.

All other outer flag bits are forbidden. A block is valid for session processing only when its outer `flags` field is
exactly `0x00002001`; section 8.1 defines how receivers classify and handle mismatches. These header flags are
separate from the transport flags inside the payload; the latter identify the block type and whether its content is
encrypted.

The `not main flash` bit does not make the block recognizable to a standard UF2 loader, and it does not authenticate
the content.

### Family ID

Producers MUST put the ordinary UF2 target-MCU `familyID` in every block and in the signed manifest. SUF2 defines no
separate family identifier. The magic identifies SUF2, while the payload flags identify the content type.

Receivers MUST ignore blocks for another family and blocks that lack the `familyID present` flag. Before
authorization, the signed familyID MUST match every collected block and the protected target configuration. The loader
MUST check the family again at boot. This outer-family filter does not replace the signed product and address policy.

### Payload size

The 44-byte envelope leaves up to 432 bytes for useful content. Producers SHOULD use 256-byte image chunks when
practical; such a chunk has a declared payload size of 300 bytes. Other useful lengths are valid.

For image and manifest blocks alike, U MUST be between 1 and 432. The outer `payloadSize` MUST equal `4 x ceil((44 +
U) / 4)`. Receivers MUST check U before calculating the expected size and MUST reject any noncanonical declaration
before retaining or processing the block. The protected limits for each block type are described in sections 5 and 6.

U is the useful length of one chunk or fragment; it is not necessarily the complete manifest length. Useful lengths
MAY differ between blocks. For example, U values of 1, 256 and 432 produce declared payload sizes of 48, 300 and 476
bytes, respectively.

Every `data` byte after the useful content MUST be zero, including any alignment bytes inside the declared payload.
Padding carries no metadata and is not included in U. Regardless of U, the complete block remains 512 bytes.

### SUF2 payload

The 44-byte envelope is part of the UF2 `data` field. A receiver extracts the useful plaintext content; it does not
write the envelope as firmware. The meaning of `targetAddr` depends on the block type: it is an image address for
image blocks and a manifest offset for manifest blocks. `blockNo` does not determine the target address.

The following offsets are relative to the start of `data`, which begins at block byte 32. The 476-byte data field
contains the 44-byte envelope, U useful content bytes and 432 - U zero-padding bytes. Useful content starts at data
offset 44. The salt associates encrypted blocks and supplies the key derivation input; it does not grant image
authorization.

| Offset | Size | Value |
| --- | --- | --- |
| 0 | 4 | Useful content length, U (`u32`); normally 256 |
| 4 | 4 | Transport flags (`u32`): 8/9 for plaintext/encrypted image; 10/11 for plaintext/encrypted manifest |
| 8 | 4 | Encryption master-key identifier (`u32`); unused zero placeholder for plaintext content |
| 12 | 16 | Package salt; repeated in every encrypted block, zero for plaintext content |
| 28 | 16 | Per-block GCM tag; zero for plaintext content |
| 44 | U | Manifest or stored image chunk |
| 44 + U | 432 - U | Zero padding; all bytes MUST be zero |

Receivers MUST reject nonzero padding before processing any content. Padding is not part of any hash or of GCM, and a
block with U = 432 has none.

The salt remains clear so each encrypted block can be decrypted independently. Section 7.2 defines the nonce, which is
constructed by the receiver and is not transmitted. The envelope contains the 16-byte salt instead of a transmitted
nonce; the envelope remains 44 bytes and the physical block remains 512 bytes.

Manifest blocks carry slices of one exact signed manifest. Each fragment MAY be independently encrypted, subject to
receiver policy. A receiver MUST authenticate an encrypted slice before using it. It verifies the signature only after
assembling the exact manifest described in [section 6.4](#64-future-manifest-fragmentation-informative).

**Manifest storage is a local choice.** Keep the provisional manifest and the installed manifest separate until the
verified commit. For boot, retain the exact M manifest bytes, not the transport blocks. Retained length records MUST
satisfy M_max, be consistent with R, and meet the local count policy.

For a manifest block, `targetAddr` is an offset into the serialized manifest, not a flash destination. This remains
true when the offset is zero. Before retaining or decrypting a fragment, the receiver MUST validate its offset and
useful length. Section 6.4 defines exact manifest coverage; section 8.2 defines duplicate handling.

For an image block, `targetAddr` MUST identify the address of its first useful plaintext byte, as defined in [section
5](#5-package-layout). This address is the same whether the block is encrypted or plaintext. Before applying the
[local storage mapping](#83-storage-and-recovery-choices), the receiver MUST validate the address and confirm that the
block belongs to the current session. `targetAddr` does not point to the envelope or to the stored ciphertext.

### Transport flags

Transport flags encode type and encryption:

| Value | Block type | Content |
| --- | --- | --- |
| 8 (`0x08`) | Image | Plaintext |
| 9 (`0x09`) | Image | Encrypted |
| 10 (`0x0A`) | Manifest | Plaintext |
| 11 (`0x0B`) | Manifest | Encrypted |

The transport flags MUST be exactly 8, 9, 10 or 11. Bit 3 marks the typed format, bit 1 identifies the block type, and
bit 0 indicates encryption. All other bits MUST be zero. Receivers MUST reject the earlier flag values 0 through 7
before processing content, even when an image block arrives first. These flags do not negotiate extensions.

An image or a manifest fragment may use index zero. Both types share one global sequence. Receivers MUST reject
numbering that restarts for each type, since that would repeat deterministic nonces.

Plaintext blocks MUST have a zero key ID, salt and tag. They MUST NOT cause the receiver to look up or derive a key.

Each encrypted block MUST use a provisioned, nonzero master-key ID, the package's common salt and its own
authentication tag. A receiver MUST reject a zero key ID before looking up or deriving a key. It MUST NOT fall back to
plaintext.

The transport fields are not part of the signature. GCM's additional authenticated data binds the complete typed
transport flags.

## 4. Package association

A session collects one update. Producers MUST NOT interleave blocks from different updates, and a new update starts
only after a [local reset](#82-sessions). SUF2 has no signed identifier for an image. The salt ties together the
blocks of one encryption run, but it does not identify a particular signed manifest.

All blocks in a session MUST agree on `familyID` and `numBlocks`. They MAY differ in type and in whether they are
encrypted. The signed family is matched as described in section 3.

The first encrypted block the receiver retains fixes the session's master-key ID, which MUST be nonzero, and its salt.
Every later encrypted block MUST match both before it is processed. Plaintext blocks carry only zero placeholders, so
they can neither set nor change that choice. Record whether a salt has been set separately from its value, because an
all-zero salt is a legal random value. [Section 7.2](#72-independent-block-encryption) covers the key's lifetime.

Receiving a block and processing it are separate events, and the receiver tracks them separately. F and N come from
the types of the blocks received, not from any signed field. A conflicting duplicate or a conflicting count fails the
session; a receiver never replaces a block at an index or changes its type. Sections 5 to 9 add the final checks of
coverage and digests.

Blocks from different packages, or from different encryption runs by someone holding the master key, may pass the
early checks. The resulting candidate MUST still match one verified manifest exactly. Missing or extra ranges fail
coverage, and bytes that differ from the authorized image fail digest verification. If interchangeable blocks
reconstruct the same authorized image, this format cannot distinguish them by their package of origin. Magic values,
labels and valid tags do not establish complete reception. Before the manifest arrives, a receiver may make only
bounded provisional writes; in destructive recovery, those writes can already affect the candidate.

## 5. Package layout

An image contains L included bytes arranged in R nonempty regions. The format sets no small limit on R. Producers MUST
preserve every included byte at its original address, and MUST reject overlapping input ranges, even when the
overlapping bytes are identical. Producers MUST NOT silently move bytes, discard them or fill gaps. An explicitly
requested fill becomes part of the image. If a target cannot accept the image, the producer reports that limit instead
of changing the image to fit.

Producers MUST merge adjacent included bytes into maximal regions ordered by address. They then split each region into
contiguous chunks of 1 to 432 bytes without crossing a gap. The recommendation to use 256-byte chunks does not impose
a grid. Chunks may have different lengths, including adjacent short chunks.

N is the actual number of image chunks. It is not signed and cannot be inferred from L alone. If producers split each
region into 256-byte chunks, N is the sum of `ceil(region length / 256)` over all regions. Both L and N MUST be
nonzero. A producer may split the same signed regions differently without changing their digests or signing
authorization.

The package has T = F + N blocks. Producers MUST assign each block a unique `blockNo` from 0 to T - 1, with no gaps.
Both F and N MUST be nonzero. To check image order, select the image blocks and order them by `blockNo`. Their address
ranges MUST increase without overlap. If the addresses are out of order, the receiver MUST reject the package; it MUST
NOT sort the blocks by address to repair it. Manifest blocks do not affect image order, and manifest offsets need not
follow block-number order.

Receivers MUST build the image map from each block's own `targetAddr` and U, even if the manifest has not arrived yet.
They MUST NOT infer a common base address by subtracting an offset derived from the chunk index.

| blockNo | targetAddr | Canonical content | Useful bytes |
| --- | --- | --- | --- |
| Any manifest index b | O_b (manifest offset) | Manifest bytes at O_b | U_b, from 1 to 432 |
| Image index b_i, i = 1 ... N | A_i | Image-typed plaintext chunk P_i | U_i, from 1 to 432 |

`numBlocks` MUST equal T and fit u32. After ordering image blocks by `blockNo`, receivers MUST check the following:

- Each image chunk length U_i MUST be between 1 and 432 bytes.
- The address A_1 of the first image chunk MUST equal S_0, the start of the first signed region.
- For each later chunk, A_(i+1) MUST be at least A_i + U_i. Equality means the chunks are adjacent. A greater address
  means there is an excluded gap. Gaps are allowed, even after a short non-final chunk. Any overlap or decreasing
  address is rejected.
- Every image chunk MUST fit entirely within one signed region. A chunk cannot cross a gap, omit signed bytes or add
  bytes outside the signed regions.
- The chunks for each region MUST cover every address from S_j through S_j + L_j - 1 exactly once, with no gaps or
  overlaps. The sum of all U_i values MUST equal L.
- The receiver MUST receive every global index and process every block. The manifest and image both require exact
  coverage. A matching digest over pre-existing bytes does not make up for a block that was never received.

Receivers MUST apply the padding rules in section 3. They MUST reject any observable ordering, overlap or encoding
conflict. If a check is deferred, it MUST be completed before the image is authorized.

Each A_i and the last useful address, A_i + U_i - 1, MUST fit u32. Receivers MUST use checked or wider arithmetic for
end addresses, sums and counts so that none can wrap around. For a sparse image, the distance between its lowest and
highest addresses is neither its included length nor its required storage size.

Before verifying the manifest, receivers MUST enforce protected limits:

- The receiver MUST limit T (`numBlocks`) to the configured block and metadata capacity. Until it has classified every
  block, it does not know how many are image chunks, so it MUST NOT assume N = T - 1.
- It MUST count unique image blocks and bytes against the configured image-chunk and included-byte limits.
  Retransmissions do not increase either count. Once all block types are known, the checked byte total MUST equal L
  and N <= L <= 432 x N.
- It MUST independently limit the number of manifest fragments, their ranges and their unique coverage as described in
  section 6.4.
- Before writing plaintext, it MUST verify that each image range and its candidate-storage mapping fit protected
  address and storage policies. It MUST NOT allocate storage from the sparse address span or write into gaps. These
  checks remain provisional until the signed policy, exact coverage and all digests pass.

Receivers MAY choose separate capacities for image chunks and manifest fragments. C is the image-chunk capacity;
C_manifest is the manifest-fragment capacity. Each MUST be between 1 and 432 bytes. The receiver MUST document both
capacities and reject larger input before decryption or plaintext storage. Manifest storage MUST support M_max, but it
need not be RAM. A shared decryption buffer needs only max(C, C_manifest) bytes, not space for the complete manifest.

**Example: sparse image.** 257 bytes at `0x08000000` and 12 at `0x1FFF0000` give R = 2, M = 200, L = 269. With
256-byte splitting, N = 3 and the package is four blocks (2,048 bytes), without gap filling. This receiver accepts the
two regions, has M_max = 280 bytes, C = 256 and 256-byte staging slots at `0x20000000`:

| Block | Useful content | targetAddr | Example staging address |
| --- | --- | --- | --- |
| 0 | 200-byte manifest (manifest type) | `0` | Bootloader-selected manifest buffer |
| 1 | 256 image bytes (image type) | `0x08000000` | `0x20000000` |
| 2 | 1 image byte (image type) | `0x08000100` | `0x20000100` |
| 3 | 12 image bytes (image type) | `0x1FFF0000` | `0x20000200` |

Blocks 0, 1, 2 and 3 declare payload sizes of 244, 300, 48 and 56 bytes. Block 2 has three zero bytes inside its
declared payload for alignment and 428 outside it. Blocks 0, 1 and 3 have 232, 176 and 420 zero bytes outside their
declared payloads. Encryption changes no lengths or addresses.

This example's manifest-at-zero layout permits image slot offset 256 x (i - 1), requiring 768 bytes. It is not a
general mapping rule. Slot tails are excluded; staging addresses are local, not signed destinations.

For the sparse image above, using chunks of 257 and 12 bytes instead gives N = 2 and a 1,536-byte package. This layout
needs a larger chunk capacity and a different mapping from the staging slots shown. The signed bytes may remain
unchanged, but the producer must update the block count and numbering. If the package is encrypted, it must also
rebuild every encrypted block under a fresh salt and a new K_pkg. Ciphertext MUST NOT be reused with changed AAD.

**Example: fragmented manifest.** One region of 300 bytes at `0x08000000` gives R = 1 and M = 160. A receiver with C =
256 and C_manifest = 80 needs two manifest fragments and two image chunks of 256 and 44 bytes, so T = 4. The producer
interleaves the blocks and numbers them in this order:

| Block | Type | targetAddr | Useful bytes | Declared payload size |
| --- | --- | --- | --- | --- |
| 0 | Image | `0x08000000` | 256 | 300 |
| 1 | Manifest | `80` | 80 (manifest bytes 80 to 159) | 124 |
| 2 | Image | `0x08000100` | 44 | 88 |
| 3 | Manifest | `0` | 80 (manifest bytes 0 to 79) | 124 |

The image chunks cover 300 bytes exactly, and the second starts at `0x08000000` plus 256. The two fragments cover
manifest bytes 0 to 159 exactly. The image blocks, taken in `blockNo` order (0 then 2), have increasing addresses, and
the interleaved manifest blocks do not affect that order. The manifest fragments are placed by their offsets, not by
their block numbers. Each block's nonce comes from its global number 0, 1, 2 or 3, never from a per-type count. A
receiver accepts these blocks in any order but verifies the signature only after both fragments are present.

The package size is 512 x (F + N) bytes. With a small manifest and 256-byte image chunks, this is about twice the
included image size. Shorter chunks or more manifest fragments increase overhead; larger chunks reduce it. Gaps add no
bytes to the package. Each platform handles flash alignment according to its own storage rules. See [the
rationale](../project/rationale.md#why-use-uf2).

Producers SHOULD emit ascending indices; receivers MUST accept any arrival order, including highest first. Delivery
order never establishes image order.

## 6. Manifest

The manifest is a 56-byte header, R used 40-byte entries and a 64-byte signature: M = `120 + 40 x R`, R >= 1. Omit
unused entries. The format does not limit a manifest to one transport block or to a few regions.

**Encoding bound.** R and every manifest-byte offset MUST fit u32. Using wider arithmetic, M MUST be no greater than
0x100000000. Since M = 120 + 40 x R, the largest permitted R is 107,374,179 and the largest resulting manifest length
is 0xFFFFFFF0. This is an encoding limit, not a resource recommendation.

**Count acceptance is local policy.** R is the actual region count in the signed manifest. Any expected count,
R_expected, comes from local configuration; it is not a manifest field. SUF2 does not prescribe a value or comparison
rule. A system may require one exact count, accept a set of counts, or accept any count within its resource limits.
Receivers MUST enforce their configured count and section policies before authorization and again at boot.

**Bounded storage.** Before reception, receivers MUST establish a protected maximum serialized manifest length, M_max,
together with fragment and metadata limits. These limits come from local configuration. M_max also applies at boot,
and incoming or retained metadata MUST NOT set or increase it. SUF2 does not prescribe how an implementation derives
this capacity from its count policy or how it allocates the storage. Before using a region-table or signature offset,
the receiver MUST establish the exact M and confirm M <= M_max.

For R values of 1, 2, 3 and 4, M is 160, 200, 240 and 280 bytes, respectively. A capacity of 280 bytes can hold all
four sizes; local policy determines which region counts are accepted. R values of 5, 6 and 7 produce manifests of 320,
360 and 400 bytes, which still fit in one block. At R = 8, the manifest is 440 bytes and must be fragmented. Larger
manifests require both sufficient target capacity and an appropriate local policy.

The offsets and sizes in the following tables describe the complete plaintext manifest, not its individual transport
fragments.

| Offset | Size | Value |
| --- | --- | --- |
| 0 | 4 | Manifest magic, ASCII `SUF2` (53 55 46 32) |
| 4 | 12 | Product name; fixed-width printable ASCII, zero-padded when shorter |
| 16 | 4 | Signing-key identifier (`u32`) |
| 20 | 4 | Region count, R (`u32`), nonzero and within format/local bounds |
| 24 | 8 | Creation timestamp (`u64`), UTC Unix seconds; zero means unknown |
| 32 | 16 | Creator name; null-terminated printable ASCII, zero-padded; informational only |
| 48 | 4 | `security_version` (unsigned `u32`); covered by the manifest signature and available for optional platform rollback policy |
| 52 | 4 | familyID (`u32`); signed target MCU family, matching every collected block and protected target configuration |
| 56 | 40 x R | Signed region table, in increasing address order |
| 56 + 40 x R | 64 | ECDSA signature, r followed by s |

Each region entry j, from 0 through R - 1, has the following layout. Offsets are relative to the start of that entry:

| Offset | Size | Value |
| --- | --- | --- |
| 0 | 4 | Region start address, S_j (`u32`) |
| 4 | 4 | Region plaintext length, L_j (`u32`), nonzero |
| 8 | 32 | SHA-256 digest, D_j, of exactly L_j plaintext bytes |

The receiver applies these rules to the complete manifest:

- The receiver MUST check R, M and the exact manifest length before using any region-table or signature offset.
- It MUST match the signed familyID as described in section 3. Encryption and re-chunking MUST NOT change the signed
  familyID. Changing signed metadata requires a new signature. The family label does not establish instruction-set or
  board compatibility; local image, entry-point and address policies still apply.
- Every region start and length MUST fit u32. The last included address, `S_j + L_j - 1`, MUST also fit u32. Receivers
  MUST use wider arithmetic for exclusive ends and sums.
- Entries MUST be nonempty, ordered by address and maximal. For each adjacent pair, the next start MUST be greater
  than `S_j + L_j`. This rejects overlap, disorder and adjacent entries that should have been merged.
- The receiver derives B and L from the region table; neither value is repeated in the manifest. B and the region
  starts identify image addresses, not entry points or staging bases. The table does not authorize bytes in gaps.
- Using wider arithmetic, the receiver MUST enforce `R <= N <= L <= 432 x N` and the exact coverage rules in section
  5. N is not signed.
- The receiver MUST validate product and creator encodings, product policy, included length, chunk limits and every
  signed address range. The platform separately validates its application entry mechanism.
- Protected section policy MAY require particular starts, permitted lengths or exact sizes. For every accepted region
  count, the implementation MUST document how that policy maps to the regions. These bounds do not replace signature,
  coverage or digest verification.
- This layout has no reserved manifest bytes. Producers MUST NOT append unused entries, arbitrary metadata or padding
  before the signature.

A plaintext manifest lets an observer confirm a guess about the firmware's content by comparing digests. Encrypting
the whole manifest hides its serialized bytes but not the clear block headers, and encrypting only some fragments
hides only those fragments. The image blocks still reveal the regions and the included length.

The exact retained manifest MUST be recoverable as plaintext for boot verification. Its physical storage MAY be
encrypted under [section 8.3](#83-storage-and-recovery-choices).

Outer family IDs, transport master-key IDs, block counts, addresses and useful lengths remain visible and let an
observer correlate packages. Manifest encryption does not hide this package geometry. The signing-key identifier is
inside the manifest; encrypting its bytes hides that identifier.

### 6.1 Identifiers

- **Product name.** This is a stable, vendor-assigned product code, not a marketing label or digest.
  - Encode between 0 and 12 printable ASCII bytes (`0x20` to `0x7E`). Zero-pad names shorter than 12 bytes. Every byte
    after the first null MUST be zero. A 12-byte name has no terminator. The empty name is twelve zero bytes; ordinary
    product policy determines whether to accept it, and it is never a wildcard.
  - Producers MUST reject names that are too long or contain nulls, control characters or non-ASCII bytes. They MUST
    NOT truncate, trim or change the case.
  - Receivers MUST limit reads to 12 bytes and compare the complete canonical field, case-sensitively. Spaces are
    significant. Implementations MUST NOT treat the field as an unbounded C string. For example, `SENSOR-A` is encoded
    as eight ASCII bytes followed by four zero bytes.
- **Signing-key identifier.** This selects a provisioned P-256 public key. It is not a key hash, and a receiver MUST
  NOT trust a public key supplied by the package.
- **Encryption master-key identifier.** This transport-only field selects a provisioned 32-byte K_master. It does not
  select a directly provisioned AES-GCM key. Devices that share a master key use the same identifier. Plaintext blocks
  cannot select a master key.

Both identifiers are provisioned u32 values from 1 through `0xFFFFFFFF`; they are labels, not key material. Zero is
reserved as the encryption-key placeholder in plaintext blocks. Producers and provisioning tools MUST reject zero
assignments and other invalid inputs before encoding. They MUST NOT truncate or wrap an identifier.

The mapping from each identifier to its key MUST be protected, provisioned and consistent with the producer's
configuration. Identifiers MUST be unique within the signing-key namespace and within the master-key namespace. The
same numeric value MAY appear once in each namespace. A receiver MUST reject duplicate and unknown identifiers. It
MUST NOT choose the first match, use a default key or fall back to an unsigned path. Every receiver of the same signed
package MUST map its signing-key identifier to the authorized public key.

Changing the signing-key identifier requires a new signature. Changing an encryption identifier or its inputs follows
the fresh-run rules in section 7.2. Renaming a master key does not make it safe to reuse a salt with the same
underlying key.

### 6.2 Informational creation metadata

The timestamp is a u64 containing Unix seconds since `1970-01-01T00:00:00Z`. Zero means the value is unknown or
omitted. This is producer-supplied information, not trusted time, rollback state or evidence of freshness.

The creator field contains 0 to 15 printable ASCII characters in a 16-byte, null-terminated field. Bytes after the
first null MUST be zero. An empty name is encoded as 16 zero bytes. Producers MUST reject names that are too long or
contain nulls, control characters or non-ASCII bytes; they MUST NOT truncate, trim or change case. Receivers MUST
validate the field without reading beyond its 16 bytes.

Both fields are signed labels, but they do not prove build time or authenticate a person's identity. They MUST NOT
select keys, change policy, authorize people or bypass other checks. Because a plaintext manifest exposes these
values, producers SHOULD avoid including personal information. A zero timestamp or empty creator name requires no
identity fallback.

### 6.3 Signed security version

`security_version` is an unsigned u32 from 0 through `0xFFFFFFFF`, and the manifest signature covers it. Zero is a
valid initial value, not an indication that the field is absent. Producers MUST validate the value without truncation,
wrapping or inference from the creator or timestamp. Changing it requires a new signature and, for encrypted output, a
fresh encryption run.

This is a product security counter, not a format version, semantic version or wall-clock time. SUF2 defines no minimum
value, advancement rule, protected counter storage or rollback algorithm. Without a separate policy, an older
correctly signed image remains acceptable.

Platform rollback policy MAY use this field, but only after signature verification. Such a policy needs protected
state, interruption and recovery rules, and enforcement during installation and boot. Package metadata MUST NOT set or
relax the policy. Retaining the exact signed field allows a platform to introduce rollback policy without changing the
format.

<a id="64-future-manifest-fragmentation-informative"></a>

### 6.4 Manifest fragmentation

Each manifest fragment has an offset O_b and useful length U_b. Before retaining or decrypting it, the receiver MUST
check all of these bounds:

| Quantity | Required bound |
| --- | --- |
| Offset O_b | Fits u32 |
| Useful length U_b | From 1 through C_manifest |
| Exclusive end, O_b + U_b | No greater than M_max; also no greater than M when M is known |
| Last covered offset, O_b + U_b - 1 | Fits u32 |

The receiver MUST calculate the exclusive end in wider arithmetic. It MAY equal `0x100000000` during provisional
checking and is not itself required to fit u32. Once M is known, the receiver MUST reject any retained fragment that
extends beyond M. The encoding limit in section 6 still applies to the complete manifest.

The receiver then applies these assembly rules:

1. Two different global indices MUST NOT cover any of the same manifest bytes, even if the bytes are identical. Check
   retained fragment descriptors before accepting a new fragment. An identical retransmission at the same global index
   adds no coverage.
2. If a fragment is encrypted, the receiver MUST authenticate it before reading, parsing or writing its plaintext to
   provisional manifest storage. A fragment may split a header field, region entry or signature. Neither offsets nor
   lengths need to be aligned.
3. Once the receiver has the header bytes that contain R, it MUST validate R and calculate M within protected bounds
   before using any region-table or signature offset. This is only a structural check; it does not authorize the
   manifest. The receiver MUST check all retained fragments against M and reject any bytes beyond the manifest's end.
4. Before verifying the signature, the receiver MUST have exactly one complete manifest. Distinct fragment ranges MUST
   cover every byte from 0 through M - 1, with no gaps or extra bytes. Missing block indices mean reception is
   incomplete. If all indices arrived but the manifest still has gaps, verification fails.
5. Manifest fragments and image chunks share the global numbering defined in section 5. Both counts MUST be nonzero,
   and together they MUST equal T and stay within the documented total and per-type limits. Using wider arithmetic,
   require F <= M <= 432 x F. Do not number each type separately, count retransmissions as new fragments or assume
   that manifest fragments occupy the start of the sequence.

Fragmentation does not require a complete RAM buffer. A bounded storage mapping may expose the assembled plaintext
view for verification and retention. All fragments belong to the one manifest authorizing this image; independently
signed components are outside this profile.

For release compatibility, see [section 11](#11-releases-and-compatibility).

## 7. Cryptographic construction

### 7.1 Whole-image authorization

The signature covers manifest metadata and each region's address, length and plaintext digest, not transport
encryption/chunking. There is no ciphertext digest or whole-image GCM.

- **Region digest D_j** = SHA-256 of exactly the L_j plaintext bytes in region j, in increasing address order starting
  at S_j.
- **Signed message** = `"SUF2-REGION-MANIFEST"` || `0x00` || manifest[0..M - 65].
- **Signature** = ECDSA P-256 with SHA-256 over the signed message.

Each region digest covers only that region's plaintext bytes. It MUST NOT include domain strings, descriptors,
headers, nonces, tags, padding or gaps. The signed table binds the region's address and length. Receivers MUST verify
each region separately, not hash the concatenation of all regions.

The signed message consists of the 21-byte domain prefix followed by the serialized 56-byte manifest header and its 40
x R bytes of region entries. Its total length is 77 + 40 x R bytes (117, 157, 197 and 237 bytes for R = 1, 2, 3 and
4). The final 64-byte signature is not included. Producers MUST sign exactly this message. They MUST NOT sign only the
region digests, re-encode the message or derive signed bytes from fragment boundaries.

Re-chunking may change N, not the signed manifest/digests. Exact reception coverage remains mandatory. Changing any
signed metadata, address, length or digest requires new signing.

Before hashing a region, the receiver MUST validate the table, bounds and storage mapping. It then hashes the region's
exact signed length from actual plaintext storage. It MAY reuse one SHA-256 context for successive regions. Storage
encryption does not change the digest input; boot verification uses the installed mapping rather than the transport
map.

The message is hashed exactly once with SHA-256. An API that hashes its input receives the complete signed message. An
API that takes a prehashed value receives the SHA-256 of that same message. Hashing the message twice is not
permitted. Store `r || s` as two 32-byte big-endian integers.

For P-256 order n (`0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551`), require 1 <= r <= n - 1 and
1 <= s <= (n - 1) / 2. Producers MUST normalize larger s to n - s; verifiers MUST reject out-of-range/high-S values.

### 7.2 Independent block encryption

**Derivation:** provision uniformly random 32-byte K_master dedicated to this profile; it MUST NOT serve as an AES-GCM
key or another protocol's key. Generate a fresh 16-byte CSPRNG salt per run. Use [RFC 5869
HKDF](https://www.rfc-editor.org/rfc/rfc5869.html), SHA-256, both Extract and Expand:

```text
PRK   = HKDF-Extract(salt = package_salt, IKM = K_master)
K_pkg = HKDF-Expand(PRK, info = "SUF2-PACKAGE-AEAD-v1", L = 32)
nonce = u32(blockNo) || bytes[8] of zero
```

Info is 20 ASCII bytes, no terminator; K_pkg is 32 bytes. Nonce is 12 bytes: actual global blockNo little-endian plus
eight zeros, never transmitted. Producers and receivers MUST NOT substitute image ordinals, slots or per-type
numbering.

**Receiver key handling.** A receiver MUST bind the master-key ID and salt when it first retains an encrypted block,
and MUST derive K_pkg exactly once, when it first processes an encrypted block. It then uses that same key for every
later block and every duplicate check, whether the key lives in software or in hardware. A receiver that buffers
blocks may postpone the derivation. A session of plaintext blocks derives nothing.

An encrypted block whose ID or salt differs from the bound values MUST be rejected without deriving another key.
Plaintext blocks never change the bound values. If derivation fails, or the key is missing or invalid when it is
needed, the session MUST fail and report the cause. The receiver MUST NOT quietly derive the key again.

A receiver MAY erase K_pkg as soon as it no longer needs it: after collection closes and every retained encrypted
block has been processed, or immediately when the session enters Failed. It MUST keep the derivation marker, the
Failed or closed state and the bound ID and salt until local reset, so that erasing the key can never lead to a second
derivation or to resumed processing. A reset discards the key, the selection and the marker.

The exactly-once rule makes receiver key work predictable; it is not a requirement of HKDF. It is the deliberate
mechanism constraint identified in [section 1.2](#12-implementation-choices-informative). Binding the master-key ID
and salt separately prevents the encryption context from changing mid-session.

For encrypted block b = `blockNo` with useful length U:

- **AAD** = `"SUF2-PACKAGE-BLOCK-AEAD"` || `0x00` || `u32(familyID)` || `u32(transport flags)` || `u32(encryption
  master-key identifier)` || `u32(numBlocks)` || `u32(b)` || `u32(targetAddr)` || `u32(U)` || `package_salt`.
- For a manifest fragment at global index b, encrypt exactly manifest[O_b..O_b + U - 1], including any signature bytes
  in that slice. Set `targetAddr = O_b`.
- For image ordinal i at global index b_i, encrypt exactly P_i, the U_i plaintext bytes at A_i. Use b_i, not i, as the
  nonce index. Do not encrypt gaps or slot padding.
- Use AES-256-GCM with K_pkg, the constructed nonce and AAD to produce U ciphertext bytes and a 16-byte tag.
- Repeat package_salt in every encrypted block, place tag and ciphertext at the offsets in [section
  3](#3-uf2-derived-transport-profile), then zero-pad the stored content.

AAD is exactly 68 bytes: 23 domain bytes, one zero byte, seven little-endian u32 fields and the 16-byte salt. Flags
bind type; targetAddr binds address/offset. `payloadSize` follows authenticated U but is not itself in AAD. Derivation
needs no manifest.

Before deriving a key or decrypting content, the receiver MUST apply the available checks of type, index, range,
useful length and session association. Manifest-dependent checks follow authenticated assembly. AAD authenticates the
transport claims; the manifest signature and region digests provide image authorization.

Receivers MUST verify tags before plaintext storage, manifest parsing or release outside bounded decryption buffers.
Pre-verification library output is untrusted and MUST NOT escape.

Master-key holders can produce tags, not signing authorization. Individual image chunks have no signature of their
own. In both transport modes they remain provisional until manifest verification, policy, exact coverage and every
digest pass.

**Fresh runs.** Each encryption run MUST use a new, independently generated 16-byte CSPRNG salt. Producers MUST NOT
deliberately reuse a salt under the same actual master key, MUST NOT accept user-supplied salts or nonces, and MUST
encrypt each selected index only once per run. If encryption fails, discard the run and start again with a fresh salt.

Exact copies/retransmissions need no new salt or encryption. Changed content, signature, coverage, chunking, key label
or authenticated header requires fresh salt and rebuilding every encrypted block, even when signing is reusable.

**Residual risk.** A repeated salt under the same master key repeats K_pkg and the whole nonce sequence. Random
generation cannot rule this out completely. For q independent runs under one master key, the collision probability is
approximately `q x (q - 1) / 2^129` while it is small; 2^32 runs give about 2^-65. In this estimate, q counts all
encryption runs under the same actual master key across all producers, not a separate count for each process.
Deployments must assess the risk at fleet scale and depend on CSPRNG quality and master-key protection. Receivers
cannot prove freshness, and a salt provides neither replay protection nor a unique image identity.

**Limits.** SUF2 needs no shared invocation ledger. Each derived key uses deterministic 96-bit nonces with distinct
32-bit indices bounded by numBlocks; counters MUST NOT wrap. [NIST SP 800-38D sections
8.2.1/8.3](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf) distinguish this
construction. Key/nonce uniqueness, GCM data/forgery limits and aggregate salt risk still apply; usage is not
unlimited.

Example: 1 MiB at 256-byte splitting plus one manifest uses 4,097 blocks. Assigning manifest zero/images 1 ... 4,096
uses those nonce indices; other numbering is valid. Distribution requires no additional encryption.

### 7.3 Producer sequence

1. Preserve included addresses/bytes, reject overlaps and merge adjacent included bytes. Check format bounds and the
   target's documented limits without changing the image to fit them.
2. Construct the exact M-byte manifest: header, used region entries and signature space. Validate numeric and name
   inputs before encoding. Use the same target familyID in the signed header and every outer header.
3. Hash each region's exact plaintext, write its start/length/digest, then sign the complete manifest and normalize
   low-S.
4. Split image regions and the serialized manifest into valid chunks. Assign globally unique indices; image indices
   follow address order. Manifest fragments use their byte offsets, not a required index prefix.
5. Choose each block's encryption mode. Common options are **none**, **firmware only**, and **all blocks**. Selective
   mixtures MAY be produced subject to receiver policy.
6. If any block is encrypted, select a nonzero provisioned master-key ID, generate one fresh salt and derive K_pkg.
   Encrypt each selected block exactly once using its actual global index and the section 7.2 AAD. Plaintext blocks
   carry canonical zero key/salt/tag placeholders.
7. Write T, typed flags, useful lengths, canonical payload declarations and zero padding. Do not interleave updates in
   one receiver session.

### 7.4 Byte-complete example (informative)

This example packages the 16 bytes `00` through `0f` at target address
`0x08000000`. It uses product `EXAMPLE`, signing-key ID 1, family
`0x12345678`, security version zero, an unknown timestamp and an empty creator.
The family and address are illustrative; local policy must authorize them.
There is one region, one manifest block and one image block: R = F = N = 1,
M = 160 and T = 2. Both blocks are plaintext.

For this example only, signing-key ID 1 selects the following public P-256
point in uncompressed SEC1 encoding. It is a public test fixture, not a
product trust anchor:

```text
04
6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
```

The complete manifest follows. Each line gives a decimal byte offset and
16 bytes in hexadecimal. Bytes 0 to 55 are the header, 56 to 95 are the
region entry, and 96 to 159 are the low-S signature.

```text
000: 535546324558414d504c450000000000
016: 01000000010000000000000000000000
032: 00000000000000000000000000000000
048: 00000000785634120000000810000000
064: be45cb2605bf36bebde684841a28f0fd
080: 43c69850a3dce5fedba69928ee3a8991
096: 94cb8520eb6b29347cd488255275aa72
112: fd26828886e9635b7485072fa154dfee
128: 384eb23863b2160c25688a044ea8ce04
144: 1080a1e78a425fe3a1dae06eb17e678f
```

The signed message is the 21-byte prefix `"SUF2-REGION-MANIFEST" || 0x00`
followed by manifest bytes 0 to 95. Its SHA-256 is
`ff64cc5c78db5c3d5922aa7a95f7a30c234042fd6e7c204f305567f27fce715b`.
Another valid ECDSA signature for these fields may differ.

These tables specify every byte of both 512-byte blocks. Ranges are inclusive;
zero runs contain exactly the stated number of zero bytes. Concatenating
block 0 and block 1 produces the complete 1,024-byte package.

| Block 0 byte range | Bytes |
| --- | --- |
| 0 to 31 | `5355463257515d9e0120000000000000cc000000000000000200000078563412` |
| 32 to 39 | `a00000000a000000` (U = 160, manifest type 10) |
| 40 to 75 | 36 zero bytes: key ID, salt and tag |
| 76 to 235 | The complete 160-byte manifest above |
| 236 to 507 | 272 zero-padding bytes |
| 508 to 511 | `306fb10a` |

| Block 1 byte range | Bytes |
| --- | --- |
| 0 to 31 | `5355463257515d9e01200000000000083c000000010000000200000078563412` |
| 32 to 39 | `1000000008000000` (U = 16, image type 8) |
| 40 to 75 | 36 zero bytes: key ID, salt and tag |
| 76 to 91 | `000102030405060708090a0b0c0d0e0f` |
| 92 to 507 | 416 zero-padding bytes |
| 508 to 511 | `306fb10a` |

Block 0 declares a payload size of 204 bytes; block 1 declares 60.
The region digest is SHA-256 of the 16 image bytes only. Neither the
envelopes nor the padding contributes to that digest.

## 8. Receiver behavior

### 8.1 Sector classification and block processing

1. Ignore a block whose outer magic differs, including standard UF2 magic `0x0A324655` with a matching family.
2. Ignore a block that lacks the `familyID present` flag or names another family. Such blocks MUST NOT start, change
   or fail a session.
3. Apply the [session-state rules](#82-sessions) before any validation. Input that arrives after collection has closed
   cannot change retained data or results.
4. For a classified block with the expected family, receivers MUST require outer `flags` to equal exactly
   `0x00002001`. They MUST reject a block with `0x00002000` (`familyID present` without `not main flash`) or any other
   value. If it arrives while collecting, the receiver MUST fail the session and report the cause. If no session
   exists, it MUST enter Failed without retaining candidate bytes.
5. With no session, or while collecting, check the remaining transport fields, the local bounds and the session
   association. A failure puts the session in the Failed state and reports its cause.

A receiver MUST NOT fall back to accepting plain UF2 as authorized firmware.

**Buffering.** Before retaining a block, the receiver MUST check its layout, type, global index and total count. It
MUST check the ranges and useful length allowed for that block type, as well as padding, local bounds and session
association, under sections 3 to 6. Decryption and signature verification may happen later. Buffering MUST NOT modify
an eligible application, the loader, keys, policy or the installed manifest.

**Storing plaintext.** Before storing plaintext from an image chunk, the receiver MUST:

1. Recheck the transport fields, address range, ordering and coverage known so far, and the candidate storage mapping.
   Check all of them against protected address, byte, chunk, metadata and storage limits using checked arithmetic. If
   the manifest has been verified, the chunk MUST fit inside one of its signed regions. Buffered input remains
   untrusted.
2. Apply the [encryption policy](#93-encryption-policy), check canonical placeholders, and follow the [key-cache and
   GCM rules](#72-independent-block-encryption) before releasing plaintext. An encrypted block with key ID zero MUST
   be rejected without a key lookup. Plaintext blocks MUST NOT derive or change keys.
3. Keep the destination ineligible while modifying it, as required by [section 8.3](#83-storage-and-recovery-choices).
4. Store only the U_i useful bytes and record their association `(b_i, A_i, U_i)` with the validated storage location.
   The receiver MUST check every destination offset and capacity, and preserve earlier chunks, excluded gaps and
   protected state during aligned flash operations. Storage indices MUST NOT be used as nonce indices.

**Storage mapping choices.** A direct write resolves A_i through protected platform policy. Alternatively, an
implementation MAY use fixed slots. In that case, S is the locally chosen slot stride in bytes, and each chunk MUST
fit its slot. A global-slot mapping MAY reserve S x T bytes and place block b_i at offset S x b_i, leaving manifest
slots unused. A compact mapping MAY instead assign stable slots to image blocks only. These are examples, not required
layouts.

**Timing:** processing MAY precede manifest arrival or wait for manifest/full collection.

**Manifest.** Apply policy and verify GCM before parsing or storing a decrypted fragment. Assemble fragments as
described in section 6.4. The receiver MAY retain the original ciphertext. It MAY defer signature verification until
[section 9.1](#91-candidate-verification-and-commit), but MUST verify the signature before authorized copying or
eligibility, even if it made provisional writes earlier.

### 8.2 Sessions

Use protected byte/block/map/storage limits and checked arithmetic. Require 2 <= `numBlocks` <= local block limit and
`blockNo` < numBlocks. Retain bounded descriptors/conflict metadata for complete map validation; sparse span MUST NOT
size buffers/completeness.

States are logical, not API names. Track receipt separately from processing; buffered ciphertext may be received but
not decrypted/written.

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

**Error precedence:** ignore only new closed-state traffic. Retained-work, verification or commit failures still enter
Failed and report before commit; boot failures still enter trusted recovery without execution.

**Collection duplicates.** A duplicate is identical only when all 512 original bytes match, including salt, tag and
padding. Comparing plaintext alone is not enough. Closed states do not classify duplicates.

Receivers MAY combine retained original blocks, per-block SHA-256 fingerprints and [authenticated
readback](#authenticated-readback). Whichever method is used, it MUST preserve enough evidence to establish full
original-block identity after ciphertext is discarded.

GCM tags MUST NOT serve as sole duplicate fingerprints: changed ciphertext can carry the old tag, and master-key
holders can construct different valid ciphertexts with equal tags. Canonical sizing does not remove these conflicts.

<a id="authenticated-readback"></a>

#### Authenticated readback (optional)

A receiver MAY replace an original block or its fingerprint with authenticated readback, but only after successfully
processing that original. This includes transport and association checks and GCM verification when the block is
encrypted. The receiver MUST preserve the exact original plaintext, descriptors and context in a form that remains
unchanged and readable. Readback proves that a repeated block is identical; it does not authorize the image.

For a repeated index, the receiver MUST:

1. Recheck the framing, payload size, placeholders and padding. Compare the repeated block's family, total count,
   block number, address or manifest offset, useful length, flags, key ID and salt with the retained original. If the
   original was plaintext, its key ID, salt and tag MUST all be zero; they are not taken from the encrypted session
   context. Equal useful lengths imply equal canonical payload sizes.
2. For an encrypted block, verify the tag again with the cached K_pkg and the original nonce and AAD. Do not derive
   another key or release plaintext during this check. For a plaintext block, require zero key ID, salt and tag
   without looking up a key.
3. Compare the useful bytes with the original bytes at the original validated storage location. Never use the repeated
   block's header to choose the destination or comparison length. A manifest fragment MUST match its exact original
   slice, including any signature bytes. Encrypted storage MUST provide the same original plaintext.
4. Accept the duplicate only if every comparison succeeds. Otherwise, fail the collection. Receivers MUST NOT rewrite
   stored bytes or descriptors, or change receipt or processing completeness.

For GCM, the same key, nonce, AAD and plaintext always produce the same ciphertext and tag. A repeated block is
identical only when its authentication succeeds and its original context, plaintext and canonical framing all match.
If two different ciphertexts have the same valid tag, the plaintext comparison still detects the difference.

Receivers MUST NOT process a buffered block early just to compare a duplicate. Until readback qualifies, they MUST use
the retained original or its fingerprint. Before reusing storage that holds duplicate-detection evidence, the receiver
MUST preserve that evidence elsewhere. If it cannot, it MUST reject the reuse. Missing evidence is an error; changed
bytes cannot reconstruct the original.

After collection closes, the receiver MAY discard evidence kept only to identify duplicates. It MUST retain anything
still needed to process data, verify coverage, copy the candidate or recover an interrupted installation. Key cleanup
follows section 7.2.

Required read/storage failures MUST fail uncommitted sessions. Every Failed transition MUST report its cause through
documented status/errors. Old-image preservation follows [section 8.3](#83-storage-and-recovery-choices); metadata
sizing follows [section 8.4](#84-resource-estimates-informative).

Local resets are disconnect, re-enumeration, reboot, timeout or local command, never package-triggered. Closing/timing
out cannot authorize incomplete reception.

**No resumed reception:** reset discards completeness/in-memory authorization. New sessions MUST receive every block
again; old bytes need not be erased, but MUST NOT count as received. Installation recovery from a complete candidate
is separate under section 8.3.

### 8.3 Storage and recovery choices

Implementations choose when to process blocks and how to map candidate data into storage. These choices do not change
the addresses authorized by the manifest.

Signed image addresses are in the target's address namespace, not necessarily physical storage addresses. Protected
platform policy resolves each signed region to its storage or execution destination.

Local policy MAY allow direct writes or a candidate mapping, but unchecked addresses MUST NOT choose where data is
written. A mapping is not relocation: before execution, the platform MUST make every verified region available at its
authenticated address in the target's execution view. It may do this by copying the data to the policy-selected
destination or by using a mapping that preserves the verified bytes.

An excluded gap is not part of the image. The package requests no erasing, programming, filling or hashing of that
gap. If a flash erase or program unit spans both included and excluded bytes, the receiver MUST preserve the excluded
bytes or reject the operation before destructive writes. Configuration words, boot flash and other special regions
require explicit protected authorization, legal programming procedures and stable readback. A valid signature alone
does not authorize changes to them.

Verified boot MUST cover executable application bytes and boot-critical firmware data, either through this image or
through an independently trusted mechanism. Platforms MUST reject any execution path that exposes unauthenticated
executable bytes in gaps. A hole that is not mapped for execution needs no storage or read operation.

Several storage strategies can satisfy these requirements:

- **Separate staging.** Verify the staged plaintext, verify it again immediately before destructive copying, then
  verify the destination before committing.
- **Inactive slot.** Receive into a slot that is not eligible to boot, then verify the slot before committing.
- **Destructive recovery.** Before overwriting the application, durably invalidate its boot eligibility or ensure
  trusted boot rejects every incomplete state. A failure or reset may destroy the old application, so an independent
  trusted recovery path MUST remain available.

Once destructive writes begin, even a validly signed but wrong or incomplete package may cost the old application. The
device remains in trusted recovery until a complete authorized image is installed. No particular storage strategy,
journal or old-image preservation method is required. Platforms MUST document their strategy, flash limits and failure
behavior. If an update is rejected before destructive writes, the installed application bytes MUST remain unchanged.
This byte-preservation rule does not guarantee that the application remains eligible to boot: a platform may
invalidate eligibility before writing, and MUST document how recovery works in that case. After destructive writes,
independent recovery may be the only guarantee.

**At-rest encryption.** Platforms MAY encrypt candidate images, installed images and manifests using their own
mechanisms, such as inline or execute-in-place decryption and device-encrypted flash. This does not change the signed
addresses, lengths, plaintext digests or manifest bytes.

Verification MUST read the plaintext that is actually stored, including the decrypted execution view of an installed
image. Hashing ciphertext or checking only the pre-storage input is not sufficient. The receiver MUST be able to
recover the exact M-byte manifest as plaintext for parsing and signature verification. Execution MUST use the verified
view, and the platform MUST protect mappings and decryption configuration so that they cannot expose unchecked bytes.

SUF2 does not define at-rest keys, algorithms, encodings or decryption. Before making an image eligible, receivers
MUST durably store the image, manifest, destination association and any decryption state needed to use it. A read or
decryption failure MUST be reported and MUST prevent authorization or boot. A boot-time failure enters trusted
recovery.

Reception does not make metadata trustworthy. Eligibility records, manifests, maps, journals and slots remain subject
to the checks above.

The exact signed manifest and its durable destination association provide the ranges and digests needed for
final-address boot verification. The transport map is not needed at boot.

During assembly or staging, the receiver needs bounded metadata for block types, indices, ranges and storage mappings.
SUF2 does not prescribe how that metadata is represented. A platform MUST preserve and revalidate any mappings needed
for recovery. It may discard them after verified installation when final-address reads no longer need them.

**Installation recovery.** If copying or commit is interrupted after steps 1 to 3 of [section
9.1](#91-candidate-verification-and-commit), the receiver MAY resume without asking for the package again. After
reset, it MUST repeat [section 9.2](#92-boot-verification) on the complete candidate, validate the recovery state and
storage mapping, and preserve the verified source. It does not need to reconstruct the transport blocks or
reception-completeness state. It MUST still verify the destination and complete steps 4 and 5. A journal locates
interrupted work; it does not authorize that work. If the receiver cannot re-authenticate a complete candidate, it
MUST require a fresh transfer.

### 8.4 Resource estimates (informative)

Examples use contiguous 64 KiB and 1 MiB images, 256-byte splitting (N = 256 and 4,096 respectively) and one manifest
at zero (F = 1). Other layouts use actual F and N, not counts inferred from L:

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

Given the original range and useful-length descriptors and the session context, two bits per block can record its type
and encryption mode; `payloadSize` follows from U. If the receiver already records each block's type, it needs one
additional bit per block to remember whether the original content was encrypted. For the two example packages, that
takes 33 and 513 bytes, respectively. Packing is optional; these counts are examples, not format fields or universal
minimums.

These are separate costs, not required RAM allocations. Account additionally for processing progress, mappings, stable
plaintext, crypto/decryption state, storage encryption, alignment and endurance. Unprocessed collection needs
originals/fingerprints; buffered receivers need no redundant fingerprint array. Incremental metadata may reside
outside RAM. See [sizing guidance](../implementers/design-guidelines.md#9-resource-planning).

## 9. Final and boot verification

### 9.1 Candidate verification and commit

After all blocks have arrived, the receiver MUST complete any checks it deferred:

1. Verify the manifest and reception description:
   - The receiver MUST have all T block indices, at least one manifest fragment (F >= 1) and at least one image chunk
     (N >= 1).
   - It MUST authenticate encrypted manifest fragments before using their plaintext and assemble exactly M bytes as
     described in sections 8.1 and 6.4. It MUST establish complete coverage before verifying the signature.
   - It MUST check the manifest length and region count, both name encodings, the signature, and the protected
     product, count, region and section policies.
   - It MUST match the signed familyID to the family collected from the blocks and the protected target configuration.
     It applies any separate security_version policy only after verifying the signature.
   - It MUST confirm image order and exact region coverage. Matching totals alone are not sufficient.
2. The receiver MUST process any buffered image blocks as described in [section
   8.1](#81-sector-classification-and-block-processing).
3. It MUST freeze the fully processed candidate and its storage map. Using validated mappings and decryption where
   needed, it hashes exactly L_j plaintext bytes from each region, excluding gaps and slot tails. Every resulting
   digest MUST match D_j.
4. Before destructive copying, the receiver MUST reverify and preserve the verified source. It MUST repeat the
   manifest, policy, signature and image checks against the destination.
5. Under [section 8.3](#83-storage-and-recovery-choices), it MUST durably retain the exact M-byte manifest in a form
   recoverable as plaintext, together with the destination association. It commits eligibility only after these
   records and the verified image are durable.

**Commit invariant:** eligibility MUST NOT become durable until every verified region and exact signed manifest are
durably stored/associated with the verified destination, including across power loss. Platforms choose records/commit
mechanisms.

All strategies MUST verify the final destination before commit; arrival-order/input-buffer hashes cannot verify later
writes.

Verified plaintext, exact manifest and required mappings MUST remain unchanged through commit/use, including under
storage encryption. Transit ciphertext may be discarded only subject to duplicate rules.

Failure forbids authorized commit, execution or export. Failed encryption MUST NOT fall back to signed-only processing.

### 9.2 Boot verification

Before **every application start**, the loader MUST obtain the exact M-byte retained manifest from the locally
selected location associated with the destination. The signed addresses are in the target's address namespace, not a
promise of physical storage offsets. Protected platform policy MUST resolve each signed region to the destination used
for boot verification. Physical storage MAY be encrypted under [section 8.3](#83-storage-and-recovery-choices).

1. Before parsing, the loader MUST bound the plaintext manifest length by M_max. It MUST require a nonzero R within
   the encoding limit and an exact length M = 120 + 40 x R before reading any field at a calculated offset. It MUST
   enforce the configured local count policy and check the magic, both name encodings and the sorted, maximal,
   nonempty region table. Transport fragment boundaries are no longer relevant.
2. The loader MUST match the signed familyID to the protected target. It MUST check the product, included length and
   every region against boot policy, including configured section constraints. Use wider arithmetic to validate read
   ranges. The creator and timestamp fields remain informational.
3. The loader MUST verify the signature with the provisioned signing key and enforce the low-S rule. Only after
   signature verification MAY it apply a separate security_version policy. SUF2 itself does not require rollback
   enforcement.
4. The loader MUST hash exactly L_j bytes of installed plaintext from the destination resolved for each S_j under
   protected platform policy, decrypting stored data if necessary and excluding gaps and padding. Every digest MUST
   match D_j. Executable bytes MUST match the view that will execute; hashing ciphertext is not a substitute.

If any boot check fails, the loader MUST enter trusted recovery without starting the application. It needs the signed
region table, never an unverified replacement. Boot does not need transport ciphertext, transport flags, the transport
master-key identifier, package salt, nonce, tag or reception map. It does need the manifest's signing-key identifier
and the corresponding provisioned verification key. Platform at-rest keys or state may also be needed.
Transit-encryption policy applies during reception; it is not part of the signed manifest.

Keep checked bytes unchanged until execution; see
[trust-chain.md](../reference/trust-chain.md#2-requirements-for-a-verified-boot-claim).

### 9.3 Encryption policy

The same signed manifest permits any encryption mixture; protected receiver policy independently selects accepted modes:

- **Optional encryption:** any mixture, including an encrypted manifest with plaintext images; encrypted blocks
  require GCM and every image requires final signature/digest checks.
- **Firmware encryption required:** reject plaintext images before writes, even before manifest arrival; manifest
  encryption is optional.
- **All-block encryption required:** every manifest fragment and image chunk must be encrypted, regardless of index;
  reject incompatible plaintext before use.
- **Plaintext transport only:** reject encryption even with a provisioned master key. Devices without master keys also
  cannot accept encrypted blocks.

Policy rejection MAY precede buffering or wait for processing, but MUST precede incompatible plaintext
release/parsing/storage. Track every block's required coverage; one encrypted block never satisfies requirements on
others.

Policy MUST be protected locally; package/producer settings cannot select or relax it.

Signing authorizes plaintext, not transport. Anyone holding plaintext/manifest can remove transit encryption; only
receiver policy refuses it. Signing is always mandatory; partial encryption provides no confidentiality for plaintext
portions.

## 10. Installation (informative)

For the required storage and recovery outcomes, see [section 8.3](#83-storage-and-recovery-choices). For practical
flash-layout and resource choices, see [design-guidelines.md](../implementers/design-guidelines.md).

## 11. Releases and compatibility

SUF2 has no numeric format-version field. This specification fixes the block layout, transport flags, manifest
encoding and cryptographic domains. Publication records and implementation support are maintained in the [release
guidance](../deployment/releasing.md) and [support and validation](../project/support-and-validation.md).

The SUF2 format is stable: implementations MUST interpret the wire structures and cryptographic meanings as specified
here. A compatible implementation or tooling change does not revise the format. An incompatible format change requires
a distinct release and MUST follow the discrimination, domain-separation and authenticated-meaning requirements below.
Stability of the format does not imply that every implementation conforms, or that any implementation has been
independently security-reviewed or hardware-validated.

Any later incompatible change MUST be a new release with three properties:

- **Wire discrimination.** Old receivers MUST NOT process incompatible framing. Unrecognized magic is ignored;
  recognized but unsupported flags are rejected before retaining or writing candidate content, subject to the
  classification and state rules in section 8. Flags work only at a location that old receivers check and that they
  already reject for unknown values. An accepted pattern MUST NOT be reused for an incompatible meaning. MCU family,
  manifest-only changes and release names cannot discriminate image-first input.
- **Domain separation.** Changed cryptography uses new domain strings.
- **Authenticated meaning.** If a change alters how the signed manifest bytes are interpreted, the new format MUST use
  a distinct signature domain or an authenticated format identifier. The outer magic and flags are not signed, so they
  cannot protect the meaning of signed bytes on their own. Without such a binding, a signature for one interpretation
  could be presented under another.

The current typed flags 8, 9, 10 and 11 make no promise of compatibility with earlier contiguous, mapped or untyped
layouts. Receivers reject the earlier flag values 0 through 7 before any write, as [section 3](#transport-flags)
requires, and ignore standard UF2 magic.

The earlier `SUF2-MAPPED-IMAGE` descriptor stream MUST NOT replace the per-region digest construction. The AEAD
domains `SUF2-CHUNK-AEAD`, `SUF2-BLOCK-AEAD`, `SUF2-MAPPED-BLOCK-AEAD` and `SUF2-REGION-BLOCK-AEAD` MUST NOT replace
the domain in section 7.2.

Receivers MUST reject recognized input that has an undefined layout or undefined values, instead of ignoring it. They
MUST NOT infer a release, negotiate weaker checks or reinterpret an incompatible layout. Reserved bytes are neither a
version mechanism nor an extension mechanism.

Changing encrypted transport requires rebuilding every encrypted block under a fresh salt. Updating the parser or
relabeling a key is not enough.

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

Platform-managed encrypted storage is permitted under [section 8.3](#83-storage-and-recovery-choices), but its keys
and mechanisms are not specified here. The signed `security_version` field is present but does not by itself enforce
rollback protection. One authenticated image MAY contain several address regions, which share a single authorization
and commit decision.

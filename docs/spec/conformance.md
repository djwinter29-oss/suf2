# SUF2 conformance test catalogue

Use this catalogue to test an implementation against the
[SUF2 specification](suf2-specification.md). It describes fixtures and
expected outcomes; it does not report test results. Case IDs are labels for
this catalogue, not part of the format. Treat published IDs as stable reporting
identifiers: do not reuse or silently renumber them. If a case is replaced or
split, retain an explicit retirement note that names its successor IDs so
historical reports remain traceable. Write retirement notes as
`<ID> is retired; replaced by <successor IDs>`; the evidence reporter recognizes
that wording and keeps the retired ID in reports.

The specification defines the wire format and receiver requirements. This
catalogue supplies the test fixtures and cases. For current implementation
support and evidence, see [support and validation](../project/support-and-validation.md).

## Find your way around

| What you are working on | Start here |
| --- | --- |
| A portable receiver | Sections 1–5 cover package acceptance, rejection and receiver behavior. |
| Boot, storage or recovery integration | Section 6, alongside the receiver cases that apply to your design. |
| A host packer | Section 7; use sections 1 and 5 for package acceptance and encrypted output checks. |
| Robustness checks or frozen fixtures | Sections 8 and 9. |
| Recording results | [Reporting results](#reporting-results). |
| Existing implementation evidence | [Automated checks and assertion sources](../project/support-and-validation.md#automated-checks). |

### Browse all sections

[Reporting results](#reporting-results) ·
[1. Valid packages](#1-valid-packages) ·
[2. Signature and manifest](#2-signature-and-manifest) ·
[3. Image integrity](#3-image-integrity) ·
[4. Transport and receiver](#4-transport-and-receiver) ·
[5. Encryption](#5-encryption) ·
[6. Platform integration](#6-platform-integration-and-assurance) ·
[7. Producer tests](#7-producer-and-signing-pipeline-tests) ·
[8. Robustness](#8-robustness-activities) ·
[9. Published vectors](#9-published-vectors) ·
[Fixtures and stages](#fixtures-and-stages)

Shared fixture defaults, notation and stage labels are collected under
[fixtures and stages](#fixtures-and-stages). Unless a case says otherwise, use
those defaults.

For complete package bytes to use as fixtures, see the
[frozen test vectors](../../tests/firmware/vectors/dashboard.json). They are
inputs for tests, not conformance results.

For a portable receiver pass, start with V1, V4, S1a, I1, T7 and E1. Add PR1
when checking a producer. Platform checks such as B3 (modified installed
image) and B5 (no eligible image) require a supported target and belong on a
separate boot-validation path; they are not host smoke tests. These are
starting points, not a reduced conformance suite.

## Reporting results

Mark each case **Pass**, **Fail**, **N/A** (with a reason), or **Not run**.
Keep portable checks (sections 1–5), platform checks (section 6) and producer
checks (section 7) separate. Include the contract, processing strategy and
destination policy you tested.

The expected outcome describes receiver behavior; the result describes what
you observed. If a case expects rejection, a correct rejection is a **Pass**.
Use **Fail** when behavior differs, **N/A** when the case does not apply, and
**Not run** when you did not complete the case. In generated evidence,
**Partial** applies only to a related assertion, not to the full case.

Report every case ID independently. Lettered suffixes (for example, S1a or
T73b) are separate cases, not variations to combine into one result. For a
case that lists alternatives, repeated inputs or injection points, report each
branch separately with its distinguishing input in brackets. Use the
variation labels given with the case; when the case gives concrete input
values, record those values rather than grouping them under one result. For
example, use
`V49[mode=signed-only,order=0-1-2-3]`,
`B2b[boundary=write-after-chunk-1]`, or
`PR14[change=chunking]`. A case passes only when every required variation
passes; identify the failing input in the report. Do not combine different
failure causes into one result.

For example, V7 expects the package to remain incomplete while a block is
withheld and to be accepted after the block arrives. Mark it **Pass** only if
both parts happen.

For current coverage, results and platform limitations, see
[support and validation](../project/support-and-validation.md). To collect native-package evidence, run:

```sh
python3 tests/firmware/native/report_conformance.py \
  build/tests-firmware/native/suf2_verify_package
```

The report records related assertions and full-case dispositions. A related
assertion alone does not establish a full-case pass, and a successful report
does not claim full conformance.

Run general cases under every supported strategy. Buffer-first reception is
also conformant: a receiver may wait to decrypt or write plaintext until it
chooses to process the blocks. Mark a strategy-specific case **N/A** only when
that strategy is not supported.

Run duplicate cases for each declared comparison method and record the method
you used. Authenticated readback applies after successful processing of the
original block, using its stable view and context. For buffered blocks not yet
processed, compare the original block or its fingerprint instead. If a method
is unsupported, mark the case **N/A** and explain why.

- **Accept:** the manifest signature, local policy, chunk checks and final image
  hash all pass. The platform may then commit boot eligibility.
- **Reject:** end the session and report why; do not commit the candidate. If
  destructive writes have not begun, keep the installed application bytes
  unchanged. This does not guarantee boot eligibility if the platform
  invalidated it earlier. After destructive writes begin, follow the documented
  recovery policy.
- **Ignore:** leave the session unchanged for unrelated sectors and for any
  block received while Collected, Verifying or Committed. Do not trigger
  authentication or readback.
- **Drop and report:** discard incoming SUF2 input, report the existing Failed
  state and do no further processing.
- **Incomplete:** the manifest or chunks are missing, so do not commit the
  candidate. A reset discards reception completeness.
- **No boot:** keep the application from running and enter trusted recovery.

## 1. Valid packages

Start with basic signed and encrypted packages. Later cases cover addressed
regions, processing strategies, fragments and producer/receiver agreement.

### Basic packages and processing strategies

| ID | Case | Expected |
| --- | --- | --- |
| V1 | Signed-only one-chunk image (`numBlocks = 2`, including manifest) | Accept |
| V2 | Signed-only multiple chunks with a short last chunk | Accept |
| V3 | Signed-only image length is a multiple of 256 | Accept |
| V4 | Firmware-only encryption: plaintext manifest and every image chunk encrypted under one salt/K_pkg with implicit nonces and valid tags | Accept under optional or firmware-required policy |
| V5 | Reverse arrival order | Accept |
| V6 | Shuffled order, with the manifest-typed block arriving last | Accept; buffering until manifest arrival or full collection is permitted |
| V7 | Duplicate one block, withhold another, then send it | Incomplete, then Accept; no duplicate rewrite or completeness increment |
| V8 | Every block repeated identically | Accept without duplicate flash writes |
| V9 | Interleaved unrelated sectors | Ignore unrelated sectors; Accept |
| V10 | Signed-only image of 4,096 bytes | Accept |
| V11 | Encrypted short last chunk | Accept; exclude zero padding from GCM and plaintext hash |
| V12 | Provisioned signing key B | Accept |
| V13 | Product P2 and lowest included address B = `0x08010000` | Accept |
| V14 | Provisioned master key K2 | Accept |
| V15 | Incremental strategy only: receive/decrypt encrypted chunks directly to candidate flash | Accept within declared buffer/metadata bounds; no complete ciphertext image retained |
| V16 | Repackage the same signed manifest and plaintext with a different master key or as signed-only under optional-encryption policy | Accept; encryption metadata is transport-only, manifest/signature unchanged |
| V17 | Buffer-first strategy only: retain the full signed-only or encrypted package, then verify/process it | Accept; no plaintext writes required during collection; verify actual final destination before commit |
| V18 | Encrypted-staging strategy only: retain reordered blocks and defer decryption until collection closes | Accept; retain required transport metadata and recheck it during processing |
| V19 | Fully encrypted package, including the manifest, with valid per-block GCM and signature | Accept under optional, firmware-required or all-block-required policy |
| V20 | Under optional policy and C = 256, use one 600-byte region (chunks 256, 256 and 88) with a manifest at index 0; encrypt image indices 1 and 3, leave index 2 plaintext, and test both manifest modes | Accept both manifest variants; final plaintext digest and signing authorization stay the same |
| V21 | Only the manifest encrypted; all image chunks plaintext | Accept under optional policy; encrypted metadata alone provides no image confidentiality |
| V22 | Plaintext blocks arrive before the first encrypted block, then mixed remaining blocks with one master-key ID | Accept under optional policy; plaintext zero key IDs do not establish or change the master-key selection |

Report V20 as `V20[manifest=plaintext]` and
`V20[manifest=encrypted]`. Keep the image, keys, signed manifest and region
digest the same between runs; use a fresh salt and rebuild encrypted blocks
for each run.

### Addressed regions and boundaries

| ID | Case | Expected |
| --- | --- | --- |
| V23 | 257 bytes at an allowed application base plus 12 bytes in the allowed remote test-data region: L = 269, N = 3, four SUF2 blocks | Accept; short non-final chunk ends the first region; no gap filling |
| V24 | Two one-byte regions separated by a span greater than the local included-byte limit | Accept within address/count/map policy; size and allocation depend on included bytes/chunks, not the address span |
| V25 | Adjacent source records form one region, including a 64 KiB HEX linear-address crossing | Accept after canonical merging/chunking; source-record boundaries are not image-region boundaries |
| V26 | Multiple short regions, shuffled delivery and manifest last | Accept; no global requirement that non-final chunks have U = 256 |
| V27 | Final one-byte region at `0xFFFFFFFF`, with that byte explicitly added to local address policy | Accept with a wider exclusive end of `0x100000000`; no address truncation |
| V28 | Image chunk with U = 432 and payload size 476, repeated in plaintext and encrypted transport with C = 432 | Accept with no data-area padding; manifest length is determined independently by R |
| V29 | Adjacent chunks of 1, 257 and 432 bytes in one region, with C = 432, payload sizes 48, 304 and 476, and shuffled delivery | Accept with N = 3 and L = 690; mixed lengths and adjacent short chunks are valid |
| V30 | Signing and master-key IDs both 1, then both 0xFFFFFFFF, with each mapped to its correct provisioned key | Accept; unsigned boundary values and separate key namespaces are valid |
| V31 | Empty product name and a full 12-character printable ASCII name, each explicitly accepted by protected name policy | Accept; empty is 12 zero bytes and the full-width name has no null terminator |
| V32 | One-to-four regions under one bootloader with M_max = 280 bytes and no additional count restriction, repeated with plaintext/encrypted single-fragment manifests | Accept within the same manifest-byte limit; M = 160/200/240/280 and canonical declarations 204/244/284/324 |
| V33 | Valid timestamp zero, 0xFFFFFFFF and 0x100000000; empty and 15-character terminated creator names | Accept with otherwise valid authorization; metadata does not provide freshness or user identity |
| V34 | Re-chunk identical signed regions using different N and valid transport fields | Accept with the same signed manifest after exact coverage; boot needs no transport chunk boundaries |
| V35 | Fixture CSPRNG yields an all-zero salt for an encrypted run with provisioned master-key ID 1, interleaved with plaintext zero placeholders | Accept; nonzero encrypted ID selects K1, zero salt is not an unset marker, and plaintext cannot change selection |
| V36 | Encrypted image block arrives before the encrypted manifest under incremental processing | Derive K_pkg from that block's clear salt and verify its tag before provisional storage; manifest arrival is not required for decryption |
| V37a | Use correctly signed packages with four regions and corresponding packages with fewer maximal regions; keep every range inside the same protected address policy | Accept each valid map; do not fill gaps or discard included bytes |
| V37b | Under M_max = 200 bytes with no additional region-count restriction, use correctly signed one- and two-region manifests | Accept within the same byte limit; do not impose an extra count restriction |
| V38 | Valid signed security_version 0, 1 and 0xFFFFFFFF, then an older/lower value, with no separately configured rollback policy | Accept; encode/retain exact u32 and verify signature; the field alone does not enforce freshness |

### Session handling and fragmented packages

Each V39a–V39f case starts with a fresh session. Keep all package bytes valid
except for the deliberate ID mismatch in V39d or salt mismatch in V39e.

For V40c, use the same 512-byte image and product in two valid one-region
packages, with independently signed F1 and F2 manifests. Split the image into
chunks at global indices 1 and 2 and put the one-block, 160-byte manifest at
index 0. Keep each signed manifest and image fixed while testing
`signed-only`, `firmware-only`, `all-blocks`, and
`selective-manifest+image-1` under optional-encryption policy. In the selective
mode, encrypt the manifest and image block 1; leave image block 2 plaintext.
For each package family and mode, test the matching target with all six arrival
orders: `0-1-2`, `0-2-1`, `1-0-2`, `1-2-0`, `2-0-1` and `2-1-0`. Test the
mismatched target with `0-1-2` and `2-1-0`, covering manifest-first and
image-first delivery. Generate a fresh salt for each encrypted run. Report
each combination separately, for example
`V40c[family=F1,target=F2,mode=selective-manifest+image-1,order=2-1-0]`.

| ID | Case | Expected |
| --- | --- | --- |
| V39a | Process a mixed plaintext/encrypted package with the manifest last; run separately under each supported buffered/deferred strategy | Derive K_pkg once for the encrypted session |
| V39b | Process a signed-only package | Do not derive K_pkg |
| V39c | In one encrypted session, receive plaintext blocks before and after the first encrypted block | Plaintext blocks do not change the selected master-key ID or salt |
| V39d | After selecting ID A and a salt, receive a block with ID B, the same salt, and a valid tag under B | Reject before using the cached key; do not derive a second key |
| V39e | After selecting ID A and a salt, receive a block with ID A, a different salt, and a valid tag for that salt | Reject before using the cached key; do not derive a second key |
| V39f | Reset after an encrypted session, then process a new encrypted package | Derive a new session key; do not reuse the previous session's selection |
| V40a | Independently sign an F1 manifest and use matching F1 outer headers; test against protected targets F1 and F2 | Accept on F1; Ignore on F2 |
| V40b | Independently sign an F2 manifest and use matching F2 outer headers; test against protected targets F1 and F2 | Accept on F2; Ignore on F1 |
| V40c | Run the defined family, encryption-mode and arrival-order matrix | Accept when target and signed family match; Ignore a mismatch before session start. An accepted install must retain and boot-check the signed familyID |
| V41a | During collection, use authenticated readback for a processed plaintext image block with its canonical declaration and alignment padding | Accept an exact match without fingerprints; reject mismatches; do not rewrite or advance completeness |
| V41b | During collection, use authenticated readback for a processed encrypted image block with its canonical declaration and alignment padding | Accept an exact match without fingerprints only after GCM reauthentication; reject tag or content mismatches; do not rewrite or advance completeness |
| V41c | During collection, use authenticated readback for a processed plaintext manifest fragment with its canonical declaration and alignment padding | Accept an exact match without fingerprints; reject mismatches; do not rewrite or advance completeness |
| V41d | During collection, use authenticated readback for a processed encrypted manifest fragment with its canonical declaration and alignment padding | Accept an exact match without fingerprints only after GCM reauthentication; reject tag or content mismatches; do not rewrite or advance completeness |
| V41e | Repeat the supported V41a–V41d readback checks with platform-encrypted storage | Read back and compare the exact original context and slice; reauthenticate encrypted originals. Accept exact matches without fingerprints, reject mismatches, and do not rewrite or advance completeness |
| V42a | During collection, use originals or fingerprints for unprocessed blocks and authenticated readback for processed blocks | Accept duplicates only after the applicable identity check; reject conflicts and do not force early processing |
| V42b | After collection closes, submit another block while retained work is pending | Ignore it without comparison; duplicate-only evidence may be released, but retain anything still needed for pending work |
| V43a | Image chunks with useful lengths 1, 12, 256, 257 and 432; configure C = 432 and adequate local limits | Accept canonical declarations and exact zero padding; retain the fixed physical block size |
| V43b | Manifest fragments with useful lengths 1, 12, 256, 257 and 432; configure C_manifest to permit each selected length, M_max = 440 bytes and adequate local limits | Accept canonical declarations and exact zero padding; retain the fixed physical block size |
| V44a | In Collected, submit identical, different and malformed blocks after duplicate-proof cleanup and any permitted package-key cleanup | Ignore without incoming-triggered GCM, HKDF or readback; do not change session state |
| V44b | In Verifying, submit identical, different and malformed blocks after duplicate-proof cleanup and any permitted package-key cleanup | Ignore without incoming-triggered GCM, HKDF or readback; let retained work continue and keep all data it still needs |
| V44c | In Committed, submit identical, different and malformed blocks after duplicate-proof cleanup and any permitted package-key cleanup | Ignore without authentication, readback or state change |
| V45 | Raise trusted limits for 5, 7, 8 and 40 maximal one-byte regions; use single-fragment and fragmented manifests as their lengths permit | Accept without a format four-region cap; preserve every region and verify exact manifest/image coverage, signature and every digest |
| V46 | Interleave types across global indices, including an image at zero and a manifest offset-zero fragment at a nonzero index; reverse/shuffle arrival | Accept; flags select type, offsets assemble the manifest and actual global indices select unique nonces |
| V47a | Split the bytes of the manifest magic across fragments | Accept after complete assembly |
| V47b | Split the bytes of R across manifest fragments | Accept after complete assembly; validate R when all its bytes are available |
| V47c | Split a region entry across manifest fragments | Accept after complete assembly and exact coverage |
| V47d | Split the signature across manifest fragments | Accept after complete assembly; do not verify before all bytes are present |
| V47e | Deliver one-byte manifest fragments with offsets unordered by global index | Accept within declared limits; assemble by offset, not arrival or index order |
| V47f | Encrypt some manifest fragments and leave others plaintext under optional-encryption policy | Authenticate encrypted slices before use; accept only after complete assembly and signature verification |
| V48a | With M_max = 440 bytes and a local exact R_expected = 4 policy, use a correctly signed R = 4 manifest | Accept; enforce the configured count independently of manifest-byte capacity |
| V48b | With M_max = 440 bytes and a local policy configured to allow R = 1, 2 and 4, use correctly signed manifests with those counts | Accept each configured count and reject counts outside the set; count acceptance is independent of manifest-byte capacity |
| V48c | With M_max = 440 bytes and no additional count restriction, use correctly signed manifests with R = 1 through 8 | Accept within the byte limit; do not add a format count field or prescribed comparison rule |
| V49 | Interleaved 300-byte image and manifest fragments with C = 256 and C_manifest = 80; test all 24 arrival orders in signed-only and fully encrypted modes | Accept each of the 48 mode/order combinations |
V49 uses image `0x08000000` (256 bytes) at index 0, manifest offset 80
(80 bytes) at index 1, image `0x08000100` (44 bytes) at index 2, and manifest
offset 0 (80 bytes) at index 3. The payload sizes are 300, 124, 88 and 124;
manifest coverage is exactly 0–159; image addresses increase in `blockNo`
order; and nonces use global indices 0–3.

### Producer and ordering checks

| ID | Case | Expected |
| --- | --- | --- |
| V50 | Producer and verifier with a message-hashing ECDSA API and with a prehashed API, using the same manifest | Both signatures cover SHA-256 of the same 77 + 40 x R-byte message, hashed once; a signature over only the region digests, or over a double hash, is rejected |
| V51 | Build packages from the same addressed records supplied in ascending and descending source order | Accept both; emitted image indices follow increasing address order, regardless of source-record order |

Report V51 as `V51[record-order=ascending]` and
`V51[record-order=descending]`.

## 2. Signature and manifest

Send the manifest first for the named-stage checks unless stated otherwise. Expect Reject without
authorization/commit. Repeat with manifest-last delivery under each supported strategy; provisional writes may already
have occurred in incremental receivers. Transport bounds may reject an impossible count before manifest checks.

The signature cases cover key selection, manifest structure and signed
metadata. S30 and S31 use malformed name fields; parsing must remain bounded
and enforce canonical encoding even when the signature is valid.

### Signature encoding and cryptographic choices

| ID | Case | [Stage](#fixtures-and-stages) |
| --- | --- | --- |
| S1a | Change one byte of an otherwise valid signature | Sig |
| S1b | Change the product name to another canonically encoded, locally accepted name without re-signing | Sig |
| S1c | Change the signing-key ID from A (1) to provisioned key B (0xFFFFFFFF) without re-signing | Sig |
| S1d | Change the creation timestamp from zero to one without re-signing | Sig |
| S1e | Change the creator from empty to `A` without re-signing | Sig |
| S1f | Change security_version from zero to one without re-signing | Sig |
| S1g | In a fully encrypted package, change familyID from F1 to F2, match the outer headers and protected target to F2, rebuild valid tags, but do not re-sign | Sig |
| S1h | Move a region start from `0x08000000` to another allowed address and keep transport coverage exact, without re-signing | Sig |
| S1i | Change a region length and adjust the image chunks to preserve exact coverage, without re-signing | Sig |
| S1j | Change a region digest without changing the image bytes or re-signing | Sig |
| S2 | `r = 0` | Sig |
| S3 | `s = 0` | Sig |
| S4 | `r = n` | Sig |
| S5 | `s = n` | Sig |
| S6 | Replace low-S with `n - s` | Sig |
| S7 | Use the smallest high-S value | Sig |
| S8 | Sign with unprovisioned C and its correct ID | SigKey |
| S9 | Sign with A, unknown key ID | SigKey |
| S10 | Carry A's ID, sign with B | Sig |
| S11 | Sign using secp256k1 while carrying A's ID | Sig |
| S12 | Sign using SHA-384 while carrying A's ID | Sig |
| S13 | Sign a SHA3-256 plaintext digest rather than SHA-256 | Plain |
| S14 | Encrypt chunks using AES-128-GCM while carrying K1's ID | GCM |

### Product and transport policy

| ID | Case | [Stage](#fixtures-and-stages) |
| --- | --- | --- |
| S15 | Canonically encoded product name `P3` | Policy |
| S16 | Lowest included address B or any included range outside policy | Policy |
| S17 | Image length 4,097 (18 blocks including manifest, within block limit) | Policy |
| S18 | Image length 8,192 (33 blocks including manifest, exactly at block limit) | Policy |
| S19 | Signed region length zero | Struct |
| S20 | Undefined transport flag | Format |
| S21 | Signed-only transport with nonzero encryption-key ID | Format |
| S22 | Signed-only block with nonzero tag | Format |

### Manifest structure and compatibility

| ID | Case | [Stage](#fixtures-and-stages) |
| --- | --- | --- |
| S23 | Wrong manifest magic | Struct |
| S24 | Sign without `SUF2-REGION-MANIFEST` domain prefix | Sig |
| S25 | Double-hash signed message | Sig |
| S26 | Little-endian signature integers | Sig |
| S27 | Earlier `SUF2MFST` or `SUF2MAP1` manifest under current transport flags | Struct |
| S28 | Correct region manifest signed with earlier `SUF2-MANIFEST` or `SUF2-MAPPED-MANIFEST` domain | Sig |
| S29 | Signing-key ID zero, even with an otherwise valid signature | Struct; no implicit default key or unsigned path |
| S30 | Product-name field with a control/non-ASCII byte | Struct |
| S31 | Product-name field with a nonzero byte after its first null | Struct |
| S32 | Correctly sign product-name variants `p1`, `P1 ` and the empty name under the ordinary fixture policy that accepts only `P1` and `P2` | Reject each at Policy; no case folding, trimming, wildcard or default-name authorization |
| S33 | R zero, outside the encoding bound, or permitted M inconsistent with R, such as M = 160 with R = 4 | Struct before calculating variable entry/signature offsets |
| S34 | Signed region entries overlap, are out of order, are adjacent, or have overflowing end addresses | Struct before reads or authorization |
| S35 | Creator has no terminator, control/non-ASCII characters or nonzero bytes after its first null | Struct, even though the field is informational |
| S36 | Plaintext block with nonzero package salt | Format; no key derivation or encrypted-session selection |
| S37 | Change signed manifest familyID F1 to F2 without re-signing; relabel all outer headers F2 and configure protected target F2 with the same accepted product, key and ranges; use signed-only transport | Sig; matching target/header labels cannot make the old signature authorize a different family |
| S38 | Correctly signed R = 3 manifest within M_max = 440 bytes under a local exact R_expected = 4 policy | Policy; sufficient storage and a valid signature cannot override the configured count rule |

For S1b–S1j, change only the named signed field and keep the rest of the
fixture valid. For S1b, change `P1` to accepted `P2` with canonical padding.
For S1g, change the familyID and matching headers/target, then rebuild the
fully encrypted transport with a fresh salt and valid tags. This isolates the
manifest signature check from GCM and family-policy failures. For S1h–S1i,
preserve exact image coverage. Malformed name encodings, table bounds and
magic belong to structure cases; master-key IDs, package salts, N and
encryption flags are transport fields, not signed fields. S37 is the separate
signed-only familyID case.

Report S32 as three runs: `S32[name=lowercase-p1]`,
`S32[name=trailing-space]` and `S32[name=empty]`. Sign each exact field
correctly so the test reaches product policy.

**Compatibility design check (not a reportable case):** before defining an
incompatible release, review the concrete old and new interpretations together.
Require a distinct signature domain or an authenticated format identifier
whenever the meaning of signed manifest bytes changes. Do not assign a
runtime conformance result until both interpretations and a byte-level fixture
are specified.

## 3. Image integrity

Image integrity depends on exact coverage and digest checks. These cases also
cover corruption after receipt and changes to the candidate image.

| ID | Case | Expected | [Stage](#fixtures-and-stages) |
| --- | --- | --- | --- |
| I1 | Flip signed-only image data | Reject before commit | Plain |
| I2 | Omit last chunk, then send it | Incomplete, then Accept | — |
| I3 | `blockNo = numBlocks` | Reject before writes | Format |
| I4 | Signed incorrect region digest, with correctly encrypted/tagged chunks and matching transport fields | Reject before commit | Plain |
| I5 | Flip ciphertext with original tag | Reject before plaintext write | GCM |
| I6 | Master-key holder creates valid chunks for an unauthorized plaintext under a legitimately signed manifest | Reject before commit despite valid tags | Plain |
| I7 | Correctly received chunks, but corrupt candidate flash before final verification | Reject before commit | Plain |
| I8 | Move a chunk to another locally allowed address while retaining the original signed region table | Reject before commit even in plaintext transport; exact coverage cannot be replaced by equal total length | Struct / Policy / Plain |
| I9 | Correct input and candidate data, but corrupt a required reception/candidate-storage map so it no longer identifies the signed ranges or correct plaintext | Reject before unsafe reads or through coverage/digest failure | Struct / Policy / Plain |
| I10 | Replace one region digest with a hash of concatenated regions or the earlier mapped-descriptor stream, then sign correctly | Reject before commit | Plain |

## 4. Transport and receiver

The groups follow the receiver path: framing, session processing, policy and
coverage, then deferred and duplicate handling. Transport counts are not
signed; all global indices and signed region bytes must still be covered.

### Framing and input bounds

| ID | Case | Expected |
| --- | --- | --- |
| T1 | Different original block for an already received index, including same plaintext with different typed flags or salt/tag | Reject association or conflicting-duplicate failure during collection |
| T2 | Conflicting count before the manifest arrives | Reject session conflict |
| T3 | Conflicting count after the manifest arrives | Reject session conflict |
| T4 | Swap chunk content between indices, retaining otherwise valid fields | GCM Reject if encrypted; Plain Reject if signed-only |
| T5 | Clear `not main flash` | Reject Format |
| T6 | Set extra outer flags | Reject Format |
| T7 | Payload size below 44 + U, above 476, or not a multiple of 4, including 296 with U = 256, 477 and 301 | Reject Format before retention or processing |
| T8 | Nonzero final padding when the last chunk arrives first | Reject immediately, before candidate write |
| T9 | Nonzero final padding when the last chunk arrives later | Reject immediately, before candidate write |
| T10 | Wrong first outer block magic | Ignore without session change |
| T11 | Wrong second outer block magic | Ignore without session change |
| T12 | Wrong end outer block magic | Ignore without session change |
| T13 | Highest-numbered block first, pause, then send rest | Incomplete, then Accept |
| T14 | Fail, reset locally, then send valid package | New session Accepts |
| T15 | Receive part, reset, then send only previously missing chunks | Incomplete; no old completeness reused |
| T16 | Large signed region lengths, large transport N and candidate-slot arithmetic | No arithmetic wraparound or out-of-bounds write; enforce local limits |
| T17 | Chunk at `0xFFFFFFF0` with U = `0x20` | Reject overflowing useful address range before plaintext writes; no wraparound |
| T18 | Repeat a declared receive/fail/reset workload 100 times for each supported strategy and limit profile | Every measurement stays within its declared cap. Transient session state returns to its reset baseline; retained storage stays within its cap without cycle-to-cycle growth |

Define one workload for each supported strategy and limit profile. Use the
largest valid fixture under that profile and a fixed arrival order. In each of
100 cycles, reset, start a session, receive and process up to a named boundary,
inject the same documented failure, confirm Failed with no commit, submit one
more block to confirm it is dropped, then reset again. Record resource caps,
receiver-owned RAM scope (including fixed buffers, heap and stack), per-cycle
peak RAM, maximum fingerprint count, bitmap bits, occupied storage slots and
post-reset retained counts.

Label results with all comparison dimensions, for example
`T18[strategy=incremental,profile=profile-1,workload=workload-1,fixture=fixture-1,failure=storage,boundary=after-block-3-processed]`.
Compare measurements only when the strategy, profile, workload, fixture,
failure and boundary match. State whether a boundary means receipt or
processing; otherwise report results as separate, implementation-specific
measurements.

### Session processing and storage

For T37a–T37c, send image chunks before the manifest and repeat under each
supported processing strategy. Buffer-first receivers need not write plaintext
during collection; earlier incremental writes must remain ineligible, with
recovery following the declared destination policy.

| ID | Case | Expected |
| --- | --- | --- |
| T19 | Plain UF2 for own MCU family | Ignore; no fallback authorization |
| T20 | SUF2-magic block with family-present flag clear | Ignore; no fallback authorization |
| T21 | Send more blocks in failed session before reset | Drop and report; remain failed |
| T22a | Submit identical then different blocks in Collected | Ignore both without authentication/readback; retained work and candidate remain unchanged |
| T22b | Submit identical then different blocks in Verifying | Ignore both without authentication/readback; retained work and candidate remain unchanged |
| T22c | Submit identical then different blocks in Committed | Ignore both without authentication/readback; retained work and candidate remain unchanged |
| T23 | `numBlocks = 34` | Reject before writes |
| T24 | `blockNo >= numBlocks` | Reject before writes |
| T25 | `numBlocks = 0` | Reject before writes |
| T26 | `numBlocks = 0xFFFFFFFF` | Reject before writes |
| T27 | New/malformed blocks during final verification or commit | Ignore without changing candidate or interrupting local work |
| T28 | Malformed first SUF2 block passing count bounds | Reject without candidate writes |
| T29 | Reset during final verification | Old session cannot commit; fresh session repeats all checks |
| T30 | Incomplete package, close or timeout, then fresh complete copy | No incomplete commit; fresh copy Accepts |
| T31 | Different plaintext signed manifests presented at the same global manifest index within one collection | Reject conflicting duplicate; never replace the retained manifest |
| T32 | Candidate storage operation fails | Report Storage failure; do not mark chunk received or commit |
| T33 | Out-of-order 256-byte chunks sharing flash erase/program boundaries | Preserve every previously received chunk; final image matches |
| T34 | Final hashing observed with shuffled arrival | Read candidate bytes in image order, not arrival order |
| T35 | Block fingerprint/read operation fails during duplicate handling | Report failure, not duplicate success |
| T36 | Send every image chunk without a manifest, then close/reset/reboot | Buffering or provisional writes allowed; no commit/boot; reset discards completeness |
| T37a | Send chunks first, then a manifest with a bad signature | Reject during processing; no commit or boot |
| T37b | Send chunks first, then a correctly signed manifest that violates product or region policy | Reject during processing; no commit or boot |
| T37c | Send chunks first, then a correctly signed table that does not exactly cover the image chunks | Reject during processing; no commit or boot |
| T38 | Unique received image count/length exceeds local image limit, or role-specific offset/U exceeds storage bounds | Reject before offending write; do not infer image count from total blocks minus one |
| T39 | Manifest received late; inspect installed retained-manifest storage before candidate authorization | Installed manifest unchanged; received manifest remains provisional |
| T40 | Change master-key ID between encrypted blocks mid-session | Reject association conflict |
| T41 | Any image U zero or above 432, including 433, 436 and 0xFFFFFFFF | Reject before writes; validate U before payload-size arithmetic |
| T42 | Individual U values pass transport checks but their sum disagrees with the late signed region-length sum | Reject before commit; earlier provisional writes remain ineligible |
| T43 | `numBlocks = 1` | Reject before writes; package requires manifest and nonempty image |
| T44 | Nonzero alignment/tail padding in manifest fragments | Reject Format before content processing, including nonzero bytes outside the declaration |
| T45 | Nonzero alignment/tail padding in image blocks with U < 432 and canonical declarations | Reject Format before content processing, including nonzero bytes outside the declaration |
| T46 | Buffer all blocks while withholding chunk processing | Collected, not Committed; receipt alone cannot authorize the image |
| T47a | Pause in Verifying before the next retained-input read; send the malformed current-family block and inject no local failure | Ignore the block without checks/readback; resume processing and reach Committed |
| T47b | Pause before the next retained-input read; send the malformed block, then fail that read | Ignore the block without checks/readback; report the read failure and enter Failed before commit |
| T47c | Pause before the next GCM provider operation; send the malformed block, then fail that operation | Ignore the block without checks/readback; report the crypto failure and enter Failed before commit |
| T47d | Pause before the next candidate-storage write; send the malformed block, then fail that write | Ignore the block without checks/readback; report the storage failure and enter Failed before commit |
| T48 | Corrupt a cached block after receipt and before processing | Recheck cached input; reject any failed structure, association, GCM or final-hash check; no commit |

Run T47a–T47d with the same fully buffered, valid firmware-encrypted package
and optional-encryption policy. After the last block is retained, start
processing and pause in Verifying immediately before the operation named by
the case. While paused, submit a copy of a retained block with the correct
SUF2 magic, outer flags and family ID, but change `payloadSize` from 300 to
301 while U remains 256. Confirm it is ignored without parsing, authentication,
duplicate comparison or readback. Resume processing; for T47b–T47d, fail only
the named operation after the malformed block has been ignored. Report the
pause point and failure injection separately, for example
`T47c[boundary=before-gcm-provider-call,failure=provider-error]`.

### Compatibility, policy and coverage

| ID | Case | Expected |
| --- | --- | --- |
| T49 | Future-contract fixture using a different first magic, with image blocks first | Ignore before candidate writes; manifest arrival is not needed for discrimination |
| T50 | Image-first input with a useful address range forbidden by local policy | Reject before plaintext writes; buffering may defer address-policy checks |
| T51 | Earlier flags 0/1, 2/3, 4/5 or 6/7 in a block with the current SUF2 magic and expected target family ID, including image-first delivery | Reject Format before candidate writes; no old-contract reinterpretation |
| T52 | Plaintext manifest (flags 10) with nonzero salt or tag | Reject Format |
| T53 | Duplicate the same block number with equal plaintext but different encryption mode or salt/tag | Reject association or conflicting duplicate; per-block choices do not relax original-block identity |
| T54 | Overlapping image descriptors, including identical bytes or overlaps first observable after reordered delivery | Reject the conflicting map |
| T55 | First chunk start differs from the first late signed region's start | Reject before commit |
| T56 | Receive a complete, otherwise valid package with two image chunks whose global indices put their addresses in decreasing order; vary delivery order | Reject the noncanonical image map before commit; neither arrival order nor address sorting repairs it |
| T57 | Sparse headers with a very large numerical gap | No span-sized allocation or gap filling inferred from headers; bound included bytes, descriptors and slots; any bounded gap access for preservation or independent platform policy is documented and excluded from the image hash |
| T58 | Sum of unique image U values differs from signed region-length sum, or overflows/exceeds local limits | Reject; duplicates and manifest fragments never increase the image sum |
| T59 | Chunk range ending above `0xFFFFFFFF` or F + N overflowing u32 | Reject before unsafe buffering/writes; use wider arithmetic |
| T60 | Standard UF2 first magic `0x0A324655` with expected target MCU family ID and otherwise valid current fields, including image-first delivery | Ignore without session change or candidate writes; no fallback to earlier framing |
| T61 | Format-valid image chunk with U = 257 under a protected local image-chunk capacity C = 256 | Report Policy rejection before decryption or plaintext storage; no oversized slot write |
| T62a | Combine signed-only image indices whose region content or coverage differs from the chosen signed manifest | Reject by exact coverage or region digests if no earlier conflict is observable |
| T62b | Combine matching-salt encrypted image indices with valid tags, created by a master-key holder, whose region content or coverage differs from the chosen signed manifest | Reject by exact coverage or region digests if no earlier conflict is observable; deliberate salt reuse by a key holder cannot authorize an image |
| T63 | SUF2-magic blocks for another MCU family, including during collection | Ignore without session change or candidate writes; family filtering is not product authorization |
| T64 | Encrypted manifest or image selects master-key ID zero, even when a faulty fixture mapping offers a key under zero | Reject Format before lookup, derivation, plaintext release or writes; no default-key or plaintext fallback |
| T65 | Missing bytes within one signed region and equal-count extra bytes in a gap or another range; total L still matches | Reject exact-coverage failure, even if old candidate bytes would give matching region digests |
| T66 | Well-formed two/four-region manifest under protected M_max = 160/200 bytes respectively; repeat with tiny fragments | Reject ranges or derived M above M_max before unsafe use; input never raises protected limits |
| T67 | A correctly signed region changes its start or exceeds a configured section length constraint while remaining within generic address bounds | Reject protected region policy; a permitted count and valid signature do not override section constraints |
| T68 | First encrypted block establishes key ID 1 and an all-zero salt; plaintext placeholders intervene; a subsequent encrypted block has the same ID but another salt and a valid tag under its own key | Reject salt association before cache use; no second derivation/rekeying, and plaintext cannot reset the selection |
| T69 | Manifest and image numbering restart separately and both claim the same global index | Reject conflicting original blocks; producers must reject index reuse before encryption; no per-type nonce namespace |

For T56, use a correctly signed two-region manifest at global index 0, with
each image chunk exactly covering one region. Assign the higher-address
chunk index 1 and the lower-address chunk index 2. Deliver indices 0, 1, 2 in
`T56[delivery=ascending-global-index]`, then 2, 1, 0 in
`T56[delivery=descending-global-index]`. Both runs must reject the same
noncanonical map.

### Deferred processing, duplicates and fragments

For T73a–T73d, use the same signed F1 package relabelled for protected target
F2, with the same product, key and ranges. Change only delivery order and
processing strategy. T74, T75a–T75c and T76 apply when authenticated
readback is selected during collection.

| ID | Case | Expected |
| --- | --- | --- |
| T70 | Single-fragment fixture at zero, images 1 and N arriving first; receiver supports its optimized N-slot mapping | Accept with bounded first/last slots; that fixture mapping is not inferred for fragmented/interleaved layouts |
| T71 | Repeat an accepted encrypted block's index/tag but change ciphertext, without producing a valid new tag | Reject using the original bytes/fingerprint or duplicate GCM verification. A matching tag alone does not prove the block is identical; do not rewrite flash |
| T72 | First HKDF derivation fails, or cached selection is unavailable/corrupt when needed | Report a cryptographic or state failure. Do not release plaintext, select a fallback key or silently retry derivation |
| T73a | With buffered processing, send a signed-only package whose outer headers say F2 but whose valid manifest is signed for F1; configure protected target F2 | Reject the signed-family mismatch before authorization |
| T73b | Repeat T73a with the manifest arriving last | Reject the signed-family mismatch before authorization |
| T73c | Repeat T73a with incremental processing | Reject the signed-family mismatch before authorization; any provisional writes remain ineligible |
| T73d | Repeat T73b with incremental processing | Reject the signed-family mismatch before authorization; any provisional writes remain ineligible |
| T74 | A master-key holder crafts different ciphertext with the same valid tag, key, nonce and AAD as an already-processed block, but different plaintext | Reject on plaintext comparison despite the valid GCM tag. Leave the candidate and completeness count unchanged |
| T75a | Overwrite or reuse storage holding the original readback comparison | Keep the original comparison data intact or refuse reuse; do not claim a duplicate match |
| T75b | Attempt a readback comparison after the plaintext view has changed | Preserve the original view; if it is unavailable, report failure and do not claim a duplicate match |
| T75c | Lose key or context required for the readback comparison | Report failure; do not claim a duplicate match |
| T76 | Reauthenticate a repeated image index with another permitted address holding equal bytes, or a different valid U carrying an equal plaintext prefix | Reject original descriptor/context mismatch; never choose the comparison destination or length from the repeated header |
| T77 | During collection or retained processing, use any declaration other than the canonical minimum, including a larger aligned zero-padded declaration with an otherwise valid GCM tag | Reject Format before using the content. For a fixed U, only the canonical declaration is valid |
| T78 | Manifest fragment U zero, above 432, or above the declared local C_manifest | Reject before buffering/decryption/plaintext storage; partial valid lengths are not complete-manifest lengths |
| T79 | Manifest offset plus U exceeds M_max or its last byte exceeds u32 | Reject before retention/decryption; no wraparound or offset-selected flash write |
| T80 | Distinct global indices cover overlapping manifest bytes, including equal content and valid tags | Reject observable overlap before accepting the conflicting fragment; equal bytes do not make a new index a duplicate |
| T81 | All global indices received but manifest coverage has a gap or extends beyond M derived from R | Reject before signature authorization; withheld global indices instead remain Incomplete |
| T82 | Complete global receipt contains only images or only manifest fragments | Reject missing required type/image coverage; no authorization from transport completeness alone |
| T83 | Tiny fragments supply R above the encoding bound, imply M above M_max, or imply M inconsistent with retained coverage | Reject before table/signature offset use or data-driven resource expansion; checked arithmetic and protected bounds remain fixed |
| T84 | Session fails after deriving K_pkg (for example, a buffered encrypted block fails GCM); send further blocks, then reset | Further blocks are dropped and reported. K_pkg may be erased on failure; if retained, it is not reused. Keep Failed state, the derivation marker and bound selection until reset so processing cannot resume or derive again; reset discards session state |

For T75a–T75c, after collection closes, release only evidence used solely
for duplicate comparison; retain any key or context still needed by pending
work.

## 5. Encryption

The encryption cases exercise tag, AAD, key, salt, nonce, policy and
processing failures. Each expects rejection, and plaintext from a failed
encrypted block must not reach candidate storage or manifest parsing. Earlier
provisional chunks may already have been written. Re-sign changed manifests
so signature checks pass; keep old tags only for AAD-mutation cases. A valid
image tag does not bind a unique manifest, so E3 can reach the final
region-digest check after decryption.

### Tags and key derivation

| ID | Case | [Stage](#fixtures-and-stages) |
| --- | --- | --- |
| E1 | Change chunk tag | GCM |
| E2 | Flip ciphertext, keeping original tag | GCM |
| E3 | Change a signed region digest and re-sign a plaintext manifest, retaining image ciphertext/tags; for an encrypted-manifest variant rebuild all encrypted blocks with a fresh salt | Plain; valid image tags do not bind the signed manifest |
| E4 | Unknown master-key ID | MasterKey |
| E5 | Signed-only package under firmware-required or all-block-required policy | Policy |
| E6 | Relabel image ciphertext as plaintext (flags 8), zero transport master-key ID/salt/tag, retain original plaintext manifest/signature; optional-encryption policy | Plain; provisional ciphertext writes cannot authorize firmware |
| E7 | Observe failed encrypted path | GCM rejection; do not fall back to signed-only handling |
| E8 | Omit `SUF2-PACKAGE-BLOCK-AEAD` prefix from AAD | GCM |
| E9 | Use manifest bytes instead of the specified transport-field/index/length AAD | GCM |
| E10 | Derive K_pkg from K2 while carrying K1's ID | GCM |
| E11 | Move valid ciphertext, salt and tag to another chunk index | GCM; both implicit nonce and AAD bind the index |
| E12 | Change signed length and transport final U consistently, retain original tags | GCM |
| E13 | Crypto library emits plaintext before rejecting the tag | GCM; output never reaches storage or diagnostics |
| E14 | Change transport flags, master-key ID or count without recomputing tag, with otherwise bounded consistent headers | GCM or earlier format/policy/key/bounds rejection |

### Encryption policy and processing

| ID | Case | [Stage](#fixtures-and-stages) |
| --- | --- | --- |
| E15 | Send plaintext image chunks before manifest under firmware-required or all-block-required policy | Policy; reject before writes |
| E16 | Buffer-first strategy only: receive a complete encrypted package containing one bad tag; repeat with bad manifest tag | Collection alone does not authenticate the package. Processing must reject before releasing the bad block's plaintext, parsing a bad manifest or committing |
| E17 | Encrypted package sent to a device whose policy accepts only signed-only packages (no master key provisioned) | Reject under Policy or MasterKey; do not write plaintext |
| E18 | Shift image target addresses within allowed ranges, retain original tags and send an image block before the manifest | GCM; target address is bound by AAD, no failed chunk plaintext released |
| E19 | Corrupt encrypted manifest ciphertext, salt or tag | GCM or earlier salt association, before manifest parsing or signature verification |
| E20 | Any plaintext manifest fragment under all-block-required policy, with every image encrypted and other manifest fragments encrypted | Policy before using the offending fragment; one encrypted fragment does not satisfy all-block policy |
| E21 | Only some image chunks encrypted under firmware-required policy; repeat with encrypted manifest | Policy before any offending plaintext image write; one encrypted block does not satisfy whole-image policy |

### Nonce, context and type binding

| ID | Case | [Stage](#fixtures-and-stages) |
| --- | --- | --- |
| E22 | Use old chunk AAD, or encrypt using an image ordinal, local slot or per-type fragment number instead of the actual global index | GCM when the substituted index differs; the exact domain, typed flags and global index are required |
| E23 | Move encrypted manifest content to an image index or vice versa, retaining salt/tag and otherwise bounded typed fields | GCM; implicit global nonce, typed flags and address/offset bind the role |
| E24 | Fully encrypted package with valid GCM tags, but an invalid manifest signature | Sig before authorization; GCM does not replace signing |
| E25 | Use earlier `SUF2-BLOCK-AEAD`, `SUF2-MAPPED-BLOCK-AEAD` or `SUF2-REGION-BLOCK-AEAD` domain with otherwise correct current headers and plaintext | GCM |
| E26 | Change an encrypted image block's outer family F1 to F2 without recomputing its tag; deliver it before the manifest on protected target F2 so filtering passes | GCM; outer family remains bound by AAD independently of the later signed-family check |
| E27 | Change the salt with original ciphertext/tag retained; repeat by changing the salt consistently in every encrypted block | GCM or earlier association failure; KDF and AAD use the actual salt |
| E28 | Use K_master directly for GCM, wrong HKDF hash/info/output length, or skip Extract with otherwise valid headers | GCM; exact derived-key construction is required |
| E29 | Encrypt image block 1 with a big-endian block-number nonce or with nonzero trailing nonce bytes | GCM; nonce layout is little-endian u32 followed by eight zeros |
| E30 | Copy ciphertext/tag from another fresh-salt package, relabel its salt to the current session's salt, preserving otherwise matching transport fields | GCM; early salt matching cannot make foreign ciphertext valid |
| E31 | Flip the encrypted manifest/image type bit while retaining ciphertext/tag and global index | GCM or earlier role-range/policy rejection; the type is authenticated, not inferred from index |

## 6. Platform integration and assurance

These cases need platform fixtures; passing a simulation alone is not hardware
evidence. DG refers to [design-guidelines.md](../implementers/design-guidelines.md);
TC to [trust-chain.md](../reference/trust-chain.md).

On the platform, check eligibility, interrupted installation, recovery,
boot-time behavior and storage.

### Authorization and recovery

Before testing B2a–B2d, label each platform fault-injection boundary. Report
each boundary separately using the bracket notation in the reporting guidance.

| ID | Case | Expected |
| --- | --- | --- |
| B1 | Candidate fails while an application is installed | No candidate commit; preserve old image with staging/inactive policy, or documented independent recovery after destructive writes |
| B2a | Interrupt reception at each receive boundary, then reboot | No partial candidate boots; the prior eligible image boots or trusted recovery starts, according to the documented destination policy |
| B2b | Interrupt candidate writes at each write boundary, then reboot | No partial candidate boots; the prior eligible image boots or trusted recovery starts, according to the documented destination policy |
| B2c | For journal-based installation, interrupt each journal-persistence boundary, then reboot | Journal progress does not authorize boot; the prior eligible image boots or trusted recovery starts, according to the documented destination policy |
| B2d | Interrupt each eligibility/commit boundary, then reboot | No unverified candidate boots; the prior eligible image boots or trusted recovery starts, according to the documented destination policy |
| B3 | Modify an installed byte | No boot |
| B4 | Modify the retained manifest | No boot |
| B5 | No eligible valid image | Trusted recovery |
| B6 | Request update mode without valid package | No unauthorized execution |
| B7 | Provide valid package after update request | Commit after final verification; boot checks still apply |
| B8 | Old but correctly signed image | Accept unless separately documented rollback policy rejects |
| B9 | Mutate verified source before copying or candidate before commit | Reject/re-verify; changed image never becomes bootable |
| B10 | Inspect interface outputs | No keys or provisional plaintext exported |
| B11 | Forge/corrupt journal | Cannot skip checks or authorize incomplete image |
| B12 | Change policy through metadata | No authorization or protected-state bypass |
| B13 | Attempt to bypass policy through recovery | No authorization or protected-state bypass |
| B14 | Attempt to bypass policy through an update request | No authorization or protected-state bypass |

### Boot-time integrity

| ID | Case | Expected |
| --- | --- | --- |
| B15 | Variable-length signed manifest retained separately from installed regions, with gaps between them | Valid boot; hash each exact signed range, not padding or gaps |
| B16 | Encrypted install retains only the signed region manifest and installed plaintext at final addresses | Valid boot without ciphertext, salt, nonce, tag, master/package keys or reception chunk map |
| B17 | Trace fragmented/interleaved image and manifest writes under direct and staging policies, including image index zero | Direct image writes use validated addresses; slots use a validated local map; manifest offsets select only bounded provisional manifest storage, never flash destinations |
| B18 | Withdraw product/B or any included address range from boot policy | No boot |
| B19 | Enable firmware-required or all-block-required policy after signed-only install | Existing valid image still boots; policy governs new transfers |
| B20 | Production trust configuration with public test signing key | Reject test-key-authorized package |
| B21 | Replace retained low-S with equivalent high-S | No boot |
| B22 | Correctly signed zero-length manifest | No boot |
| B23 | Direct receive into inactive slot, then fail/reset | Old eligible slot preserved; candidate remains ineligible |
| B24 | Direct destructive receive, fail/reset after first overwrite | Old application may be lost; independent trusted recovery accepts a fresh authorized transfer |
| B25 | Interrupt between final verification and eligibility commit | No unverified boot; commit state cannot bypass boot verification |

### Commit recovery and persistent state

Treat persisted state as data to revalidate, not authorization. Journal progress,
retained metadata and storage-decryption state do not by themselves authorize
boot.

| ID | Case | Expected |
| --- | --- | --- |
| B26 | Interrupt persistence of each region, manifest, destination association and eligibility separately | Eligibility is durable only after all matching verified bytes and the exact signed region manifest; incomplete commit cannot authorize boot |
| B27 | Installation recovery supported: reset during copy/commit, then repeat with candidate/manifest/required staging-map corruption or changed policy | Re-authenticate candidate and manifest and revalidate needed local storage mapping under current policy before resuming; never trust journal progress as authorization |
| B28 | Stage sparse regions in local slots, then install and boot | Mapping preserves every authenticated target address; do not treat B + packed data offset as the destination |
| B29 | Change a retained signed region start/length while keeping included bytes and original signature unchanged | No boot through structure/policy or signature failure |
| B30 | Change an included byte in a remote secondary region after installation | No boot; verification covers every included region |
| B31 | Change an excluded gap byte | No region-digest effect; independently enforced gap policy still applies, and no unauthenticated executable gap may become authorized |
| B32 | Layout leaves executable application content in an unverified gap without an independently trusted mechanism | Reject under platform boot policy; no verified-boot claim |
| B33 | Discard reception chunk descriptors after verified installation; boot each valid R = 1 ... 4 manifest under one M_max = 280-byte fixture with no additional count restriction | Valid boot using only the signed region table within fixed capacity; inconsistent M/R or missing entries fail boot |
| B34 | Correctly signed retained manifest exceeds M_max, has inconsistent M/R or violates configured count/section constraints; include R = 3 within M_max = 440 bytes when current local policy requires R_expected = 4 | No boot; the protected capacity/policy does not change to match retained metadata |
| B35 | Valid retained signed manifest for F1 presented at boot on protected target F2, with the same accepted product, signing key, bytes and ranges | No boot without transport headers; the signed familyID must match protected boot configuration |

### Encrypted storage and flash preservation

These cases apply only to platforms supporting independently managed storage
encryption. They do not prescribe its cipher or key format; run each supported
storage strategy and mark unsupported strategies N/A with a reason.

| ID | Case | Expected |
| --- | --- | --- |
| B36a | Store both the image and retained manifest with platform storage encryption | Preserve the signed fields and plaintext region digests; commit and boot through the exact decrypted manifest and installed execution view, without SUF2 transit keys at boot |
| B36b | Store the image with platform storage encryption and retain the manifest as plaintext | Preserve the signed fields and plaintext region digests; commit and boot through the exact manifest and installed execution view, without SUF2 transit keys at boot |
| B36c | Store the image as plaintext and the retained manifest with platform storage encryption | Preserve the signed fields and plaintext region digests; commit and boot through the exact decrypted manifest and installed execution view, without SUF2 transit keys at boot |
| B37a | Hash stored ciphertext instead of execution plaintext | No boot; verification and execution must use the same checked plaintext view |
| B37b | Mutate an included decrypted byte after verification | No boot; verification and execution must use the same checked plaintext view |
| B37c | Switch execution to a different decryption view after verification | No boot; verification and execution must use the same checked plaintext view |
| B38a | Fail a read needed to decrypt the manifest or image | Report failure; do not authorize or boot without the required plaintext view |
| B38b | Make required platform decryption state unavailable | Report failure; do not authorize or boot without the required plaintext view |
| B38c | Interrupt persistence of required platform decryption state before commit | Report failure; do not make incomplete state eligible or bootable |
| B39 | Stream partial writes into sectors containing prior bytes, including values that require 0-to-1 flash transitions | Preserve every byte outside the update and all earlier staged bytes through read-modify-erase-program |
| B40 | Install a signed region that ends partway through an erase sector containing excluded bytes | Preserve all excluded bytes in the sector, or reject before destructive writes |
| B41 | Candidate's later region exceeds the application slot after an earlier region fits | Reject during full-map preflight before invalidating metadata or changing application bytes |

Run B37a–B37c from a fresh valid installation for each case.

B33 covers region-table boot verification. Journal-specific parts apply only to integrations using a journal.

For B36a–B36c, report each supported transit mode separately as
`B36a[transit=firmware-only]`; the case suffix identifies the storage mode.
Use the same manifest and a
two-chunk image for every combination. Test each storage variation against
every transit mode accepted by protected policy: `signed-only`,
`firmware-only`, `all-block` and selective encryption of the manifest plus
image index 1, leaving image index 2 plaintext. Record the selective case as
`transit=selective-manifest+image-1`. Mark an unsupported storage strategy or
a policy-disallowed transit mode N/A with the reason; test policy rejection
separately under the applicable encryption cases.

## 7. Producer and signing-pipeline tests

Use test-only master keys and fixture randomness, never product key material.
For producers, check image conversion, signing, key and nonce handling,
encryption, and failure paths.

| ID | Case | Expected |
| --- | --- | --- |
| PR1 | Test signer returns high-S | Normalize to valid low-S |
| PR2 | One-to-four regions; none, firmware-only, all-block and selective encryption | One manifest-typed M-byte block at byte offset zero; signed regions and exact coverage; flags 8/9/10/11; HKDF-SHA-256 using info `SUF2-PACKAGE-AEAD-v1`; AES-GCM AAD using domain `SUF2-PACKAGE-BLOCK-AEAD`, the actual global b and salt; plaintext zero placeholders and correct padding |
| PR3 | Equivalent addressed bytes split into different source-record boundaries or arrival orders, with identical creation metadata, familyID, security_version and keys | Identical maximal region table, raw digests and signed fields across packers; signatures need not be byte-identical |
| PR4 | Loaded bytes in separate application/data/configuration regions, or overlapping records | Preserve all non-overlapping included bytes without implicit filling/rebasing/discard; reject overlaps; special-region authorization remains a receiver/platform decision |
| PR5 | Two one-byte regions separated by a numerical span larger than the host's included-byte limit | Three SUF2 blocks, two map entries and L = 2; no span-sized allocation or filler data |
| PR6 | Re-split the same addressed bytes using different valid chunk lengths | Recompute transport N/numbering, generate a fresh salt and rebuild every encrypted block; region table and signed manifest can remain unchanged |
| PR7 | Duplicate signing-key IDs or duplicate master-key IDs assigned to different keys in one device configuration | Reject ambiguous provisioning within that namespace; no default or first-match selection |
| PR8 | Producer/provisioning inputs use negative key IDs, values above 0xFFFFFFFF or zero for signing/encrypted master-key selections or assignments | Report invalid input; no truncation, wraparound, default-key selection or unsigned/plaintext fallback |
| PR9 | Product text longer than 12 characters or creator text longer than 15, or either containing null/control/non-ASCII characters | Report invalid input; preserve case/spaces without truncation or replacement; full 12-byte product name and empty names are valid |
| PR10 | Creator/timestamp values changed, including empty/zero and timestamp above 32-bit range | Encode exactly and sign new metadata; no identity, freshness or rollback authorization inferred |
| PR11a | Fixture CSPRNG supplies distinct fresh 16-byte salts to two independent encrypted runs | Each run uses one salt consistently across its encrypted blocks; the two runs use different salts |
| PR11b | Fixture CSPRNG fails when asked for a salt for an encrypted run | Report the RNG failure; do not emit a successful package or substitute a fallback salt |
| PR11c | User attempts to supply a package salt or nonce | Refuse the overrides |
| PR12 | Independent HKDF-SHA-256 vectors with known test master/salt, exact info and L = 32 | Extract/Expand output agrees across producers and receiver; no direct use of K_master for GCM |
| PR13 | Nonce indices 0, 1, 0x01020304 and 0xFFFFFFFE; attempt negative/overflow indices or a second encryption of one index | Exact 12-byte little-endian-index/zero-tail nonces; reject invalid inputs or repeated encryption without wrapping |
| PR14 | Exercise an interrupted encryption run, each listed change to a completed package, and exact-copy retransmission as separate variations | Apply the required outcome for each variation below |
| PR15 | Two producers independently encrypt packages under the same master key, with distinct fixture-generated salts and no shared ledger | Distinct K_pkg values; the same block numbers can recur across packages without key/nonce reuse; no global block-invocation counter required |
| PR16 | security_version 0, 1 and 0xFFFFFFFF; attempt negative/overflow values or change a valid signed value | Encode exact u32 at header offset 48; report invalid input without wrap/truncation; changed value requires new signing and fresh encrypted output, not timestamp inference |
| PR17 | Build for F1/F2; attempt negative/overflow family IDs or repackage one signed manifest for another family | Encode familyID as u32 at signed-header offset 52 and in every outer header without truncation/wrap; changing family requires new signing and fresh encrypted output |
| PR18 | Regions exceed the format encoding bound or target's documented limits | Report unsupported input without gap filling, merging nonadjacent regions or discarding bytes |
| PR19 | Five/eight/forty regions within declared target limits, with fragmented manifests and image index zero | Preserve every region; emit exact manifest/image coverage, canonical declarations and global unique indices; sign once over complete header/table |
| PR20 | Reuse an index between types, leave global numbering gaps or overflow F + N | Report invalid numbering/count before encryption; never restart nonce numbering by type |
| PR21 | Re-fragment an unchanged signed manifest across header/table/signature boundaries | Signing bytes remain unchanged; rebuild transport context and fresh-salt encrypted blocks, using each fragment's actual index/offset/U |

For PR14, start each variation from the same valid encrypted fixture and report
it separately:

- `PR14[scenario=mid-encryption-failure]`: fail after at least one encrypted
  block has been produced. Discard the incomplete run; a retry uses a fresh
  salt and rebuilds every encrypted block.
- `PR14[change=image-content]`: change image content, then update its signed
  digest and signature.
- `PR14[change=signature]`: replace the signature with a different valid
  signature over the same signed fields.
- `PR14[change=master-key-id]`: select a different provisioned master key.
- `PR14[change=signed-coverage]`: change the signed region coverage and rebuild
  the matching image chunks.
- `PR14[change=chunking]`: re-chunk the same signed image.

For each `change` variation, use a fresh salt and rebuild every encrypted
block; do not reuse old ciphertext or tags.

- `PR14[scenario=exact-copy]`: copy or retransmit the completed package
  unchanged. Preserve its ciphertext and tags; do not re-encrypt it.

## 8. Robustness activities

These are activity areas, not individually identified cases. Do not assign
case-level results until an activity is defined as a test case.

- Fuzz block/manifest parsing and sessions under fixed limits; no crash, unchecked writes, unauthorized commit or
  unbounded state.
- Exercise filesystem partial writes, rewrites and unrelated sectors; only complete validated sectors enter block
  processing.
- Exercise real flash alignment and interruption under each declared storage policy.

## 9. Published vectors

The frozen package fixtures live in
[dashboard.json](../../tests/firmware/vectors/dashboard.json); the generator is
[generate_suf2_vectors.mjs](../../tests/firmware/vectors/generate_suf2_vectors.mjs).
The set includes signed-only and encrypted packages, sparse and fragmented
images, alternate key IDs, and the
`fragmented-interleaved-image-zero` case. That V49 fixture has a 300-byte image,
a 160-byte manifest split into 80-byte fragments, image block index zero, and
fully encrypted blocks. Its block map is checked explicitly by
[test_package_verification.py](../../tests/firmware/native/test_package_verification.py).
The `fragmented-interleaved-image-zero-signed` companion uses the same block
map. The native test checks all 24 arrival orders in both modes. The same file
includes `bad-tag`, `wrong-nonce` and `wrong-aad-domain` negative packages,
which the portable verifier must reject.

These package bytes are produced by the Dashboard packer and WebCrypto
reblocking. The native package test runs them through the portable verifier;
that establishes evidence only for those inputs and the test's configured
limits. The suite also checks Python-produced packages. The separate
[host interop check](../../tests/host/check_cli_interop.py) exercises Python
and .NET outputs and, with `--dashboard`, the browser core against shared
known inputs with independent field, signature and decryption checks; it
does not claim byte-for-byte package equality, since signatures and salts are
randomized. The [host functional plan](../tests/host-functional-test-plan.md)
describes execution, applicability and dated records.
The frozen vectors are test-only fixtures, not a claim of full
conformance or hardware validation.

Remaining vector work is to cover every permitted region count and encryption
mode, add deterministic intermediate-value vectors for HKDF, nonce, AAD and
GCM output, and exercise the full fragmentation, resource-limit and receiver
strategy matrices. For shared keys, salt and inputs, deterministic
intermediates must match exactly. Producer-generated signatures may differ,
but each must verify and satisfy low-S. Re-fragmentation and re-chunking may
preserve the signature; encrypted output must be rebuilt with a fresh salt.
Until those additional inputs and checks exist, do not treat them as reportable
evidence.

## Fixtures and stages

| Setting | Fixture |
| --- | --- |
| Product names | ASCII names `P1` and `P2` accepted; `P3` rejected; encode under [section 6](suf2-specification.md#6-manifest) |
| Creation metadata | Timestamp zero and empty creator unless a case changes them; encode under [section 6.2](suf2-specification.md#62-informational-creation-metadata) |
| Security version | Signed zero by default; no rollback enforcement unless a platform case explicitly configures separate policy |
| Manifest capacity and count policy | Protected M_max = 280 bytes by default, with no additional count restriction; cases may change byte capacity or configure an expected/allowed count under [section 6](suf2-specification.md#6-manifest) |
| Block types and indices | Default existing fixtures use one manifest at zero and images 1 ... N; fragmented/interleaved fixtures use [section 5](suf2-specification.md#5-package-layout) with no type/index restriction |
| Target family | MCU family F1 expected in the signed manifest and every collected outer header; blocks for F2 are ignored unless a case changes protected target configuration |
| Lowest image addresses B | `0x08000000` and `0x08010000` |
| Allowed ranges | 8,192-byte application windows at each B, so length-policy failures can be isolated; an additional non-executable test-data window `0x1FFF0000`–`0x1FFF00FF` when a sparse case uses it |
| Maximum image | 4,096 included bytes; with C = 256 a contiguous image needs 16 image chunks and one manifest block; sparse regions may need more chunks |
| Local block limit | 33 including manifest; with C = 256 an 8,192-byte image uses exactly 33 blocks but exceeds image policy |
| Storage | Capacity for 32 image slots with a storage-slot stride of 432 and a validated global-index-to-slot map, manifest storage bounded by M_max and fragment descriptors; buffer-first fixtures retain up to 33 complete blocks unless a case raises trusted limits |
| Chunk sizes | Local image C = 256 and manifest-fragment C_manifest = 432 unless a case changes them; apply independent manifest-range limits under [sections 5](suf2-specification.md#5-package-layout) and [6](suf2-specification.md#6-manifest) |
| Payload size | Normally 300 for 256-byte content; use the declaration and padding rules in [section 3](suf2-specification.md#payload-size) unless a case mutates them |
| Encryption policy | Optional encryption unless a case specifies firmware-required, all-block-required or signed-only policy; B19 changes policy after installation |
| Keys | Published test-only signing keys A/B provisioned with IDs 1 / 0xFFFFFFFF, C unprovisioned with ID 2; test-only 32-byte master keys K1/K2 provisioned with IDs 1 / 0xFFFFFFFF in a separate namespace; these are fixture assignments only and do not imply production key provisioning |
| Encryption context | Fresh fixture-generated salt per run; derive keys, nonces, AAD and plaintext placeholders under [section 7.2](suf2-specification.md#72-independent-block-encryption) and [section 3](suf2-specification.md#suf2-payload) |

### Notation

The specification defines these terms; this key is only a reading aid.

| Symbol | Meaning in this catalogue |
| --- | --- |
| `R` | Number of signed regions |
| `M` | Serialized manifest length |
| `M_max` | Protected local maximum manifest length |
| `B`, `L` | Lowest included image address; total included image length |
| `F`, `N`, `T` | Manifest-fragment count, image-chunk count, total block count |
| `U` | Useful content bytes in one block |
| `C`, `C_manifest` | Local image-chunk capacity; manifest-fragment capacity |

### Terms used in cases

These are reading cues only; see the [cryptographic construction](suf2-specification.md#7-cryptographic-construction)
for full definitions and requirements.

| Term | Reader meaning |
| --- | --- |
| `HKDF` | HMAC-based key-derivation function |
| `K_pkg` | Derived per-package encryption key |
| `K_master` | Provisioned master key used to derive `K_pkg` |
| `AAD` | Additional authenticated data checked with an encrypted block |
| `GCM` | Authenticated encryption for a block |

To change a manifest, edit bytes only in manifest fragments at their declared
offsets. Re-sign with A unless the case tests signature handling, then split
the exact serialized bytes into fragments again. Changing encryption alone
does not change the signature.

For a valid encrypted variant, generate a fresh salt and rebuild every
encrypted block, including manifest fragments. Keep old tags only for
negative AAD or ciphertext tests. Manifest bytes are not part of image AAD.
Never use product keys.

Build fixtures under [sections 5](suf2-specification.md#5-package-layout)
and [6](suf2-specification.md#6-manifest), within the stated limits. Keep the
target family consistent in the signed manifest and outer headers. When
signed data changes, recompute its digest and signature unless the case tests
a mismatch. Re-chunking can reuse the signature, but encrypted blocks need a
fresh salt and new encryption. Do not fill gaps, restart numbering by type or
derive every address from one base.

The test harness should observe block receipt, chunk processing, session
state, candidate writes and durable commits. Unless a case says otherwise,
"write" means a plaintext candidate write. Add explicit hooks for
timing-sensitive checks.

For sparse fixtures, excluded bytes must be non-executable or checked by an
independently trusted platform mechanism. B32 removes that protection to test
rejection. Accepting sparse input alone does not establish verified boot.

| Stage | Check |
| --- | --- |
| Block | Fixed local bounds before writes |
| Format | [Transport validation](suf2-specification.md#3-uf2-derived-transport-profile): explicit type, global index, role-specific ranges/lengths, encrypted key selection, canonical payload declaration, placeholders and padding |
| Struct | M/R consistency, name encodings, sorted/maximal region table, exact manifest coverage, image index/address order and exact per-region coverage |
| Session | Candidate association and duplicate conflicts |
| Policy | Product, configured region-count/section policy, B, every included address range, included-byte/chunk/map/storage limits and encryption requirement |
| SigKey / Sig | Provisioned signing-key selection / signature verification |
| MasterKey / GCM | Provisioned nonzero master-key selection and one cached HKDF derivation per encrypted session / per-block tag verification using the actual global index, irrespective of type or storage slot |
| Plain | Raw SHA-256 of each region's actual stored plaintext versus its signed digest; no gaps or transport padding |
| Storage | Write/read/erase/program failure |

Check transport bounds and session association before buffering. Before
writing plaintext, enforce local image limits and encryption policy, then
authenticate encrypted content. Provisional writes may happen before the
manifest is complete, but finish manifest checks before authorization. Verify
the final image only after the manifest and every chunk have been processed.

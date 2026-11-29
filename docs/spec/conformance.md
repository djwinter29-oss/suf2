# SUF2 conformance test catalogue

Draft checks for the [SUF2 specification](suf2-specification.md). These are intended cases, not executed evidence. Test IDs are retained where applicable; obsolete cases are retired rather than reused.

The specification owns the region-table wire contract. This catalogue owns
fixture choices, mutations and expected outcomes, not another layout or
algorithm definition. Use the linked specification for unchanged fields and
the [prototype support status](suf2-specification.md#13-open-items) to distinguish
these intended cases from tests of earlier implementations.

## Reporting results

Record each case as **Pass**, **Fail**, **N/A** with a reason, or **Not run**. Report portable checks (sections 1-5), platform checks (section 6) and producer-pipeline checks (section 7) separately. Record the exact contract, processing strategy and destination policy.

Run common cases under every supported strategy. Buffer-first reception is conformant: general cases must not require decryption or plaintext writes before the receiver chooses to process blocks. Mark strategy-specific cases N/A only when that strategy is not supported.

Run duplicate cases under every declared comparison method. Authenticated readback applies only after successful original-block processing and with its stable original view/context; use originals or fingerprints for unprocessed buffered blocks. Record the selected method and any method-specific N/A reason.

- **Accept:** the manifest signature, local policy, chunk checks and final image hash all pass; boot eligibility may be committed.
- **Reject:** fail the session, report the cause and never commit the candidate. The old application is unchanged if destructive writes have not begun; otherwise the documented recovery policy applies.
- **Ignore:** no session change or error, for unrelated sectors or identical blocks after collection closes.
- **Drop and report:** discard incoming SUF2 input without changing a Collected, Verifying, Committed or Failed session.
- **Incomplete:** the manifest or chunks are missing; no candidate commit. A reset discards reception completeness.
- **No boot:** do not execute the application; enter trusted recovery.

## Fixtures and stages

| Setting | Fixture |
| --- | --- |
| Product names | ASCII names `P1` and `P2` accepted; `P3` rejected; encode under [section 6](suf2-specification.md#6-manifest) |
| Creation metadata | Timestamp zero and empty creator unless a case changes them; encode under [section 6.2](suf2-specification.md#62-informational-creation-metadata) |
| Security version | Signed zero by default; no rollback enforcement unless a platform case explicitly configures separate policy |
| Region capacity | Protected R_max = 4 by default; derive fixed capacity and permitted received lengths under [section 6](suf2-specification.md#6-manifest); cap changes occur only in trusted fixture configuration |
| Block types and indices | Use [section 5](suf2-specification.md#5-package-layout) unless a case deliberately mutates type or numbering |
| Target family | MCU family F1 expected in the signed manifest and every collected outer header; blocks for F2 are ignored unless a case changes protected target configuration |
| Lowest image addresses B | `0x08000000` and `0x08010000` |
| Allowed ranges | 8,192-byte application windows at each B, so length-policy failures can be isolated; an additional non-executable test-data window `0x1FFF0000`–`0x1FFF00FF` when a sparse case uses it |
| Maximum image | 4,096 included bytes; a contiguous image needs 16 image chunks and one manifest block; sparse regions may need more chunks |
| Local block limit | 33 including manifest; an 8,192-byte image uses exactly 33 blocks but exceeds image policy |
| Storage | Capacity for 32 image slots with stride S = 432 using [section 8.3](suf2-specification.md#83-storage-and-recovery-choices), a fixed manifest buffer derived from R_max and bounded descriptors; buffer-first fixtures additionally retain up to 33 complete transport blocks |
| Chunk sizes | Local image-chunk capacity C = 432 unless a case says otherwise; choose valid image and manifest lengths under [sections 5](suf2-specification.md#5-package-layout) and [6](suf2-specification.md#6-manifest) |
| Payload size | Normally 300 for 256-byte content; use the declaration and padding rules in [section 3](suf2-specification.md#payload-size) unless a case mutates them |
| Encryption policy | Optional encryption unless a case specifies firmware-required, all-block-required or signed-only policy; B19 changes policy after installation |
| Keys | Published test-only signing keys A/B provisioned with IDs 1 / 0xFFFFFFFF, C unprovisioned with ID 2; test-only 32-byte master keys K1/K2 provisioned with IDs 1 / 0xFFFFFFFF in a separate namespace; these are fixture assignments, not IDs or master-key roles in current prototype bundles |
| Encryption context | Fresh fixture-generated salt per run; derive keys, nonces, AAD and plaintext placeholders under [section 7.2](suf2-specification.md#72-independent-block-encryption) and [section 3](suf2-specification.md#suf2-payload) |

Place every changed signed manifest only in manifest-typed block zero. Re-sign manifest mutations with A unless testing signatures. Encryption choices do not change the signed manifest and never require re-signing. For valid changed encryption runs, use a fresh salt and rebuild every encrypted block, including the manifest, to reach signature or final-digest tests. Deliberately retain old tags for negative AAD/ciphertext-mutation fixtures. Changing manifest bytes does not itself add those bytes to image AAD. Do not use production keys.

Construct the manifest, block roles, lengths and numbering under [sections 5](suf2-specification.md#5-package-layout) and [6](suf2-specification.md#6-manifest), within the trusted fixture limits. Use the expected target family in signed and transport context. Recompute digests/signatures for changed signed data unless testing a mismatch. Re-chunking may reuse signing but requires fresh-salt complete re-encryption. Do not fill gaps, restart numbering by type or derive all addresses from one base.

The harness observes block receipt, chunk processing, session state, candidate writes and durable commits. Unless a case names buffer storage, "write" means a plaintext candidate write. Timing-sensitive cases need explicit hooks.

For valid sparse fixtures, excluded bytes are non-executable or checked by an
independently trusted platform mechanism. B36 removes that guarantee to test
rejection; acceptance of sparse input alone is not a verified-boot claim.

| Stage | Check |
| --- | --- |
| Block | Fixed local bounds before writes |
| Format | [Transport validation](suf2-specification.md#3-uf2-derived-transport-profile): type/index agreement, address/offset and useful-length bounds, encrypted key selection, declared-payload coverage, plaintext placeholders and all content padding |
| Struct | M/R consistency, name encodings, sorted/maximal region table, address-ordered reception map and exact per-region coverage |
| Session | Candidate association and duplicate conflicts |
| Policy | Product, B, every included address range, included-byte/chunk/map/storage limits and encryption requirement |
| SigKey / Sig | Provisioned signing-key selection / signature verification |
| AESKey / GCM | Provisioned nonzero master-key selection and one cached HKDF derivation per encrypted session / per-block tag verification with nonce index zero for the manifest and i for images |
| Plain | Raw SHA-256 of each region's actual stored plaintext versus its signed digest; no gaps or transport padding |
| Storage | Write/read/erase/program failure |

Transport bounds and session association precede buffering. Local image bounds, encryption policy and GCM checks precede plaintext writes. Manifest checks may follow provisional writes, but must precede authorization. Final Plain checks follow manifest verification and successful processing of every chunk.

## 1. Valid packages

| ID | Case | Expected |
| --- | --- | --- |
| V1 | Signed-only one-chunk image (`numBlocks = 2`, including manifest) | Accept |
| V2 | Signed-only multiple chunks with a short last chunk | Accept |
| V3 | Signed-only image length is a multiple of 256 | Accept |
| V4 | Firmware-only encryption: plaintext manifest and every image chunk encrypted under one salt/K_pkg with implicit nonces and valid tags | Accept under optional or firmware-required policy |
| V5 | Reverse arrival order | Accept |
| V6 | Shuffled order, with the manifest-typed block arriving last | Accept; buffering until manifest arrival or full collection is permitted |
| V7a | Duplicate one block, withhold another, then send it | Incomplete, then Accept; no duplicate rewrite or completeness increment |
| V7b | Every block repeated identically | Accept without duplicate flash writes |
| V8 | Interleaved unrelated sectors | Ignore unrelated sectors; Accept |
| V9 | Signed-only image of 4,096 bytes | Accept |
| V10 | Encrypted short last chunk | Accept; exclude zero padding from GCM and plaintext hash |
| V11 | Provisioned signing key B | Accept |
| V12 | Product P2 and lowest included address B = `0x08010000` | Accept |
| V13 | Provisioned AES key K2 | Accept |
| V14 | Incremental strategy only: receive/decrypt encrypted chunks directly to candidate flash | Accept within declared buffer/metadata bounds; no complete ciphertext image retained |
| V15 | Repackage the same signed manifest and plaintext with a different AES key or as signed-only under optional-encryption policy | Accept; encryption metadata is transport-only, manifest/signature unchanged |
| V16 | Buffer-first strategy only: retain the full signed-only or encrypted package, then verify/process it | Accept; no plaintext writes required during collection; verify actual final destination before commit |
| V17 | Encrypted-staging strategy only: retain reordered blocks and defer decryption until collection closes | Accept; retain required transport metadata and recheck it during processing |
| V18 | Fully encrypted package, including the manifest, with valid per-block GCM and signature | Accept under optional, firmware-required or all-block-required policy |
| V19 | Selected image blocks encrypted and others plaintext; repeat with plaintext and encrypted manifest | Accept under optional policy; same final plaintext digest and signing authorization |
| V20 | Only the manifest encrypted; all image chunks plaintext | Accept under optional policy; encrypted metadata alone provides no image confidentiality |
| V21 | Plaintext blocks arrive before the first encrypted block, then mixed remaining blocks with one AES-key ID | Accept under optional policy; plaintext zero key IDs do not establish or change the AES-key selection |
| V22 | 257 bytes at an allowed application base plus 12 bytes in the allowed remote test-data region: L = 269, N = 3, four SUF2 blocks | Accept; short non-final chunk ends the first region; no gap filling |
| V23 | Two one-byte regions separated by a span greater than the local included-byte limit | Accept within address/count/map policy; size and allocation depend on included bytes/chunks, not the address span |
| V24 | Adjacent source records form one region, including a 64 KiB HEX linear-address crossing | Accept after canonical merging/chunking; source-record boundaries are not image-region boundaries |
| V25 | Multiple short regions, shuffled delivery and manifest last | Accept; no global requirement that non-final chunks have U = 256 |
| V26 | Final one-byte region at `0xFFFFFFFF`, with that byte explicitly added to local address policy | Accept with a wider exclusive end of `0x100000000`; no address truncation |
| V27 | Payload sizes 300, 304 and 476 in one package, including a short image chunk padded to a 300-byte declaration | Accept; declarations do not change U, image bytes or the 512-byte block size |
| V28 | Image chunk with U = 432 and payload size 476, repeated in plaintext and encrypted transport | Accept with no data-area padding; manifest length is determined independently by R |
| V29 | Adjacent chunks of 1, 257 and 432 bytes in one region, with payload sizes 48, 304 and 476 and shuffled delivery | Accept with N = 3 and L = 690; mixed lengths and adjacent short chunks are valid |
| V30 | Signing and AES IDs both 1, then both 0xFFFFFFFF, with each mapped to its correct provisioned key | Accept; unsigned boundary values and separate key namespaces are valid |
| V32 | Empty product name and a full 12-character printable ASCII name, each explicitly accepted by protected name policy | Accept; empty is 12 zero bytes and the full-width name has no null terminator |
| V33 | One-to-four regions under one bootloader with R_max = 4, repeated with plaintext and encrypted manifest | Accept within the same fixed 280-byte capacity; M = 160/200/240/280 and minimal declarations 204/244/284/324 |
| V34 | Valid timestamp zero, 0xFFFFFFFF and 0x100000000; empty and 15-character terminated creator names | Accept with otherwise valid authorization; metadata does not provide freshness or user identity |
| V35 | Re-chunk identical signed regions using different N and valid transport fields | Accept with the same signed manifest after exact coverage; boot needs no transport chunk boundaries |
| V36 | Fixture CSPRNG yields an all-zero salt for an encrypted run with provisioned master-key ID 1, interleaved with plaintext zero placeholders | Accept; nonzero encrypted ID selects K1, zero salt is not an unset marker, and plaintext cannot change selection |
| V37 | Encrypted image block arrives before the encrypted manifest under incremental processing | Derive K_pkg from that block's clear salt and verify its tag before provisional storage; manifest arrival is not required for decryption |
| V40 | Change a correctly signed package from four regions to fewer maximal regions within protected address policy; repeat under R_max = 2 with one/two regions | Accept any 1 <= R <= R_max without resizing or changing the cap; no implicit filling or discarded bytes |
| V41 | Valid signed security_version 0, 1 and 0xFFFFFFFF, then an older/lower value, with no separately configured rollback policy | Accept; encode/retain exact u32 and verify signature; the field alone does not enforce freshness |
| V42 | Mixed plaintext/encrypted blocks, manifest last, buffered/deferred processing, duplicates and local reset; repeat signed-only | Exactly one HKDF derivation per session processing encrypted content, none for signed-only; exact ID/salt checks precede cache use, plaintext leaves it unchanged and a new session derives anew |
| V43 | Independently sign for F1 and F2, each matching its protected target and every outer header; repeat each signed manifest across encryption modes and shuffled delivery | Accept only on its configured family; signing authorization and retained familyID stay unchanged across encryption choices and boot checks |
| V44 | Authenticated readback supported: identically repeat processed plaintext/encrypted image and manifest blocks with minimal/padded declarations; repeat with plaintext and platform-encrypted storage | Accept without fingerprints for qualifying processed blocks; reverify encrypted duplicates using the cached key, compare exact original context/plaintext, and never rewrite or advance completeness |
| V45 | Buffer-first receiver combines original/fingerprint comparison before processing with authenticated readback afterward; repeat blocks while processing is deferred and after collection closes | No forced early decryption; original evidence remains available until readback qualifies and through closed-state duplicate handling; one cached derivation per encrypted session, with unchanged state on identical closed-state input |

V31, V38 and V39 are retired: encrypted key ID zero and arbitrary manifest positions are no longer valid. V36 retains all-zero-salt acceptance with a nonzero key ID; T60 and T67–T69 cover the now-invalid inputs.

## 2. Signature and manifest

Send the manifest first for the named-stage checks unless stated otherwise. Expect Reject without authorization/commit. Repeat with manifest-last delivery under each supported strategy; provisional writes may already have occurred in incremental receivers. Transport bounds may reject an impossible count before manifest checks.

| ID | Case | Stage |
| --- | --- | --- |
| S1 | Mutate each signed metadata field or plaintext digest, retaining original signature | Sig |
| S2a / S2b | `r = 0` / `s = 0` | Sig |
| S2c / S2d | `r = n` / `s = n` | Sig |
| S3a / S3b | Replace low-S with `n - s` / use smallest high-S value | Sig |
| S4 | Sign with unprovisioned C and its correct ID | SigKey |
| S5 | Sign with A, unknown key ID | SigKey |
| S6 | Carry A's ID, sign with B | Sig |
| S7a / S7b | Sign using secp256k1 / SHA-384 while carrying A's ID | Sig |
| S7c | Sign a SHA3-256 plaintext digest rather than SHA-256 | Plain |
| S7d | Encrypt chunks using AES-128-GCM while carrying K1's ID | GCM |
| S10 | Canonically encoded product name `P3` | Policy |
| S11a | Lowest included address B or any included range outside policy | Policy |
| S11b | Image length 4,097 (18 blocks including manifest, within block limit) | Policy |
| S11c | Image length 8,192 (33 blocks including manifest, exactly at block limit) | Policy |
| S12 | Signed region length zero | Struct |
| S14 | Undefined transport flag | Format |
| S15b | Signed-only transport with nonzero encryption-key ID | Format |
| S15d | Signed-only block with nonzero tag | Format |
| S17 | Wrong manifest magic | Struct |
| S18a | Sign without `SUF2-REGION-MANIFEST` domain prefix | Sig |
| S18b | Double-hash signed message | Sig |
| S18c | Little-endian signature integers | Sig |
| S23 | Earlier `SUF2MFST` or `SUF2MAP1` manifest under current transport flags | Struct |
| S24 | Correct region manifest signed with earlier `SUF2-MANIFEST` or `SUF2-MAPPED-MANIFEST` domain | Sig |
| S25 | Signing-key ID zero, even with an otherwise valid signature | Struct; no implicit default key or unsigned path |
| S26b / S26c | Product-name field with a control/non-ASCII byte / a nonzero byte after its first null | Struct; bounded parsing and canonical encoding are required even with a valid signature |
| S27 | Validly signed names `p1`, `P1 ` and the empty name under the ordinary fixture's accepted names `P1` / `P2` | Policy; no case folding, trimming, wildcard or default-name authorization |
| S28 | R zero, above R_max, or permitted M inconsistent with R, such as M = 160 with R = 4 | Struct before calculating variable entry/signature offsets |
| S29 | Signed region entries overlap, are out of order, are adjacent, or have overflowing end addresses | Struct before reads or authorization |
| S30 | Creator has no terminator, control/non-ASCII characters or nonzero bytes after its first null | Struct, even though the field is informational |
| S31 | Mutate timestamp, creator, security_version or any region start/length/digest while retaining a valid original signature and otherwise valid structure | Sig |
| S32 | Plaintext block with nonzero package salt | Format; no key derivation or encrypted-session selection |
| S33 | Change signed manifest familyID F1 to F2 without re-signing; relabel all outer headers F2 and configure protected target F2 with the same accepted product, key and ranges; use signed-only transport | Sig; matching target/header labels cannot make the old signature authorize a different family |

S9a/S9b and B24 are retired: there are no reserved manifest bytes. S13a/S13b and S22 are retired: N is no longer a signed field. S26a is retired: a full 12-character product name needs no terminator.

S8, S15a, S20 and S21a/S21b are retired: their separate fields or reserved slots no longer exist.
S19 is retired: signing-key IDs are assigned integers, not public-key hash prefixes.
S16 remains retired; T60 explicitly covers the revised rule rejecting encrypted master-key ID zero.
S15c is retired: no nonce field is serialized. S32 covers the plaintext salt placeholder.

For S1 use otherwise valid changes to product name, signing-key ID, creation metadata, security_version, familyID and region starts/lengths/digests. Change `P1` to accepted `P2` with canonical padding to isolate signature binding. Maintain exact coverage and M/R consistency when changing signed fields. Name encoding, table bounds and magic are structure cases. Master-key IDs, package salts, N and encryption flags are transport fields, not signed fields.

## 3. Image integrity

| ID | Case | Expected | Stage |
| --- | --- | --- | --- |
| I1 | Flip signed-only image data | Reject before commit | Plain |
| I2 | Omit last chunk, then send it | Incomplete, then Accept | — |
| I5 | Signed incorrect region digest, with correctly encrypted/tagged chunks and matching transport fields | Reject before commit | Plain |
| I6 | Flip ciphertext with original tag | Reject before plaintext write | GCM |
| I7 | AES-key holder creates valid chunks for an unauthorized plaintext under a legitimately signed manifest | Reject before commit despite valid tags | Plain |
| I8 | Correctly received chunks, but corrupt candidate flash before final verification | Reject before commit | Plain |
| I9 | Move a chunk to another locally allowed address while retaining the original signed region table | Reject before commit even in plaintext transport; exact coverage cannot be replaced by equal total length | Struct / Policy / Plain |
| I11 | Correct input and candidate data, but corrupt a required reception/candidate-storage map so it no longer identifies the signed ranges or correct plaintext | Reject before unsafe reads or through coverage/digest failure | Struct / Policy / Plain |
| I12 | Replace one region digest with a hash of concatenated regions or the earlier mapped-descriptor stream, then sign correctly | Reject before commit | Plain |

I4 (stored-digest check preceding AES-key selection) is retired. I10 is retired: raw per-region plaintext SHA-256 is now required; I12 tests incorrect constructions. There is no stored-image digest. I3 remains among block-bounds cases below.

## 4. Transport and receiver

| ID | Case | Expected |
| --- | --- | --- |
| T1 | Different original block for an already received index, including same plaintext with different salt/tag or a different valid payload size | Reject association or conflicting-duplicate failure |
| T3 / T17 | Conflicting count before / after the manifest arrives | Reject session conflict; transport count is not signed but all global indices and signed region bytes must be covered |
| T4 | Swap chunk content between indices, retaining otherwise valid fields | GCM Reject if encrypted; Plain Reject if signed-only |
| T5a / T5b / T5c | Clear `not main flash` / extra flags / nonzero manifest `targetAddr` byte offset | Reject Format |
| T6a | Payload size below 44 + U, above 476, or not a multiple of 4, including 296 with U = 256, 477 and 301 | Reject Format before retention or processing |
| T6c / T6d | Nonzero final padding when last chunk arrives first / later | Reject immediately, before candidate write |
| T7a / T7b / T7c | Wrong first / second / end outer block magic | Ignore without session change |
| T8 | Highest-numbered block first, pause, then send rest | Incomplete, then Accept |
| T9 | Fail, reset locally, then send valid package | New session Accepts |
| T10 | Receive part, reset, then send only previously missing chunks | Incomplete; no old completeness reused |
| T11a | Large signed region lengths, large transport N and candidate-slot arithmetic | No arithmetic wraparound or out-of-bounds write; enforce local limits |
| T11b | Chunk at `0xFFFFFFF0` with U = `0x20` | Reject overflowing useful address range before plaintext writes; no wraparound |
| T12 | 100 receive/fail/reset cycles | Bounded buffers, fingerprint/bitmap and storage use; no growth |
| T13a / T13b | Plain UF2 for own MCU family / SUF2-magic block with family-present flag clear | Ignore; no fallback authorization |
| T14 | Send more blocks in failed session before reset | Drop and report; remain failed |
| T16 | Identical then different block in each of Collected, Verifying and Committed | Ignore identical; drop/report other; retained package and candidate unchanged |
| I3 | `blockNo = numBlocks` | Reject before writes |
| T18b | `numBlocks = 34` | Reject before writes |
| T18c | `blockNo >= numBlocks` | Reject before writes |
| T18d / T18e | `numBlocks = 0` / `0xFFFFFFFF` | Reject before writes |
| T19 | New/malformed blocks during final verification or commit | Drop/report without changing candidate |
| T20 | Malformed first SUF2 block passing count bounds | Reject without candidate writes |
| T21 | Reset during final verification | Old session cannot commit; fresh session repeats all checks |
| T22 | Incomplete package, close or timeout, then fresh complete copy | No incomplete commit; fresh copy Accepts |
| T23 | Different plaintext signed manifests presented at the same global manifest index within one collection | Reject conflicting duplicate; never replace the retained manifest |
| T24 | Candidate storage operation fails | Report Storage failure; do not mark chunk received or commit |
| T25 | Out-of-order 256-byte chunks sharing flash erase/program boundaries | Preserve every previously received chunk; final image matches |
| T26 | Final hashing observed with shuffled arrival | Read candidate bytes in image order, not arrival order |
| T27 | Block fingerprint/read operation fails during duplicate handling | Report failure, not duplicate success |
| T28 | Send every image chunk without a manifest, then close/reset/reboot | Buffering or provisional writes allowed; no commit/boot; reset discards completeness |
| T29 | Send chunks first, then a bad signature, wrong product/region policy, or signed table not exactly covered | Reject during processing; no commit/boot; buffer-first need not write plaintext; documented recovery applies to any earlier writes |
| T30 | Pre-manifest chunk count implies minimum image length above local limit, or offset/U exceeds local image/storage limits | Reject before offending write; no arithmetic wraparound or protected-region writes |
| T31 | Manifest received late; inspect installed retained-manifest storage before candidate authorization | Installed manifest unchanged; received manifest remains provisional |
| T32b | Change AES-key ID between encrypted blocks mid-session | Reject association conflict |
| T34b | Any image U zero or above 432, including 433, 436 and 0xFFFFFFFF | Reject before writes; validate U before payload-size arithmetic |
| T35 | Individual U values pass transport checks but their sum disagrees with the late signed region-length sum | Reject before commit; earlier provisional writes remain ineligible |
| T36 | `numBlocks = 1` | Reject before writes; package requires manifest and nonempty image |
| T37a / T37b | Nonzero padding after useful content in manifest / image block with U < 432, including minimal or full declared payload and manifest-last delivery | Reject Format before content processing or image writes, even when the nonzero byte is outside the declared payload |
| T38 | Buffer all blocks while withholding chunk processing | Collected, not Committed; receipt alone cannot authorize the image |
| T39 | Malformed incoming SUF2 block after collection closes, followed separately by retained-input or storage failure | Incoming block is dropped/reported without interrupting processing; internal failure before commit enters Failed |
| T40 | Corrupt a cached block after receipt and before processing | Recheck cached input; reject any failed structure, association, GCM or final-hash check; no commit |
| T41 | Future-contract fixture using a different first magic, with image blocks first | Ignore before candidate writes; manifest arrival is not needed for discrimination |
| T45 | Image-first input with a useful address range forbidden by local policy | Reject before plaintext writes; buffering may defer address-policy checks |
| T46 | Earlier flags 0/1, 2/3, 4/5 or 6/7 in a block with this draft's magic and expected target family ID, including image-first delivery | Reject Format before candidate writes; no old-contract reinterpretation |
| T47 | Plaintext manifest (flags 10) with nonzero salt or tag | Reject Format |
| T48 | Duplicate the same block number with equal plaintext but different encryption mode or salt/tag | Reject association or conflicting duplicate; per-block choices do not relax original-block identity |
| T49 | Overlapping image descriptors, including identical bytes or overlaps first observable after reordered delivery | Reject map conflict; never commit |
| T50 | First chunk start differs from the first late signed region's start | Reject before commit |
| T51 | Image global-index order, excluding the manifest, is not increasing address order despite valid arrival-order independence | Reject noncanonical map |
| T53 | Sparse headers with a very large numerical gap | No span-sized allocation or gap filling inferred from headers; bound included bytes, descriptors and slots; any bounded gap access for preservation or independent platform policy is documented and excluded from the image hash |
| T54 | Sum of unique U values differs from signed region-length sum, or overflows/exceeds local limits | Reject; duplicates never increase the sum |
| T55 | Chunk range ending above `0xFFFFFFFF` or N + 1 overflowing u32 | Reject before unsafe buffering/writes; use wider arithmetic |
| T56 | Standard UF2 first magic `0x0A324655` with expected target MCU family ID and otherwise valid current fields, including image-first delivery | Ignore without session change or candidate writes; no fallback to earlier framing |
| T57 | Format-valid image chunk with U = 257 under a protected local image-chunk capacity C = 256 | Report Policy rejection before decryption or plaintext storage; no oversized slot write |
| T58 | Mix signed-only indices, or master-key-holder-created matching-salt encrypted indices with valid tags, whose region content/coverage differs from the chosen signed manifest | Reject by exact coverage or region digests if no earlier conflict is observable; deliberate salt reuse by a key holder cannot authorize an image |
| T59 | SUF2-magic blocks for another MCU family, including during collection | Ignore without session change or candidate writes; family filtering is not product authorization |
| T60 | Encrypted manifest or image selects master-key ID zero, even when a faulty fixture mapping offers a key under zero | Reject Format before lookup, derivation, plaintext release or writes; no default-key or plaintext fallback |
| T61 | Manifest U not in 160/200/240/280, including 156, 159, 161, 256, 281 and 436 | Reject Format before decryption or manifest retention; the same U may be valid for an image at a nonzero index |
| T62 | Missing bytes within one signed region and equal-count extra bytes in a gap or another range; total L still matches | Reject exact-coverage failure, even if old candidate bytes would give matching region digests |
| T63 | Well-formed two/four-region manifest under protected R_max = 1/2, with otherwise valid format lengths | Reject the length above M_max before buffering/decryption; never resize or raise R_max from input |
| T64 | A correctly signed region changes its start or exceeds a configured section length constraint while remaining within generic address bounds | Reject protected region policy; a permitted count and valid signature do not override section constraints |
| T65 | First encrypted block establishes key ID 1 and an all-zero salt; plaintext placeholders intervene; a subsequent encrypted block has the same ID but another salt and a valid tag under its own key | Reject salt association before cache use; no second derivation/rekeying, and plaintext cannot reset the selection |
| T66 | Manifest block has nonzero offset or partial content; test invalid U and a permitted U inconsistent with parsed R | Invalid offset/U rejects before buffering/decryption; permitted U with mismatched R rejects after authenticated decryption before table/signature offsets; no fragmented acceptance |
| T67 | Manifest type at a nonzero index, alone or following an identical manifest at zero | Reject type/index mismatch before retention/decryption; no arbitrary placement or second manifest |
| T68 | Manifest and image numbering restart separately and both claim zero | Reject image-zero type/index mismatch before retention/decryption or writes; no per-type namespace |
| T69 | Image type at index zero, including a complete all-image package | Reject before retention/decryption or slot subtraction; image receipt never substitutes for manifest zero |
| T70 | Images 1 and N arrive before manifest zero; use exactly N staging slots | Offset S x (i - 1) fits S x N capacity, with first/last slots correct and no manifest slot or extra index-to-slot mapping |
| T71 | Repeat an accepted encrypted block's index/tag but change ciphertext, without producing a valid new tag | Reject by original-byte/fingerprint conflict or duplicate GCM verification; never treat matching tag as an identical duplicate or rewrite flash |
| T72 | Repeat an accepted encrypted block with another valid payloadSize and unchanged ciphertext/tag/AAD; both variants independently pass GCM | Reject full-block conflict despite equal valid tags; payloadSize belongs to original-block identity |
| T73 | First HKDF derivation fails, or cached selection is unavailable/corrupt when needed | Report cryptographic/state failure; no plaintext release, fallback key, successful output or silent rederivation |
| T74 | Relabel every signed-only outer header F1 to F2 but keep the valid F1-signed manifest unchanged; configure target F2 with the same product, key and ranges; test manifest-first/last and buffered/incremental processing | Reject signed-family policy mismatch before authorization, despite a valid signature and matching outer labels; prior provisional writes remain ineligible |
| T75 | Authenticated readback selected during collection: a master-key holder crafts different ciphertext with the same valid tag, key, nonce and AAD as an already-processed block, but different plaintext | Reject conflicting duplicate by plaintext readback despite successful GCM and equal tags; no candidate rewrite or completeness change |
| T76 | Authenticated readback selected: attempt to overwrite/reuse its comparison storage, change its decrypted view, or discard required key/context while the session still classifies duplicates | Preserve original/fingerprint evidence before loss or refuse the change; missing/failed comparison evidence is reported, never treated as an identical duplicate or silently reconstructed from changed bytes |
| T77 | Authenticated readback selected during collection: reauthenticate a repeated image index with another permitted address holding equal bytes, or a different valid U carrying an equal plaintext prefix | Reject original descriptor/context mismatch; never choose the comparison destination or length from the repeated header |

T2 and T15 are retired: there is no package identifier for early update discrimination or manifest-ID reconciliation. T58 covers late detection of mixed updates; T23 retains conflicting-manifest rejection.

T34a and T42-T44 are retired: sparse images do not require all non-final chunks to be full or a common base derived by subtracting 256 x k. T52 is retired: adjacent chunks may have mixed useful lengths; V29 covers valid variable chunking. T33a is retired: manifest U varies with R; T61 and S28 cover length validation. T49-T51 and T53-T55 cover order, coverage, sums and ranges.

T6b (previous unused UF2 tail) remains retired; T37 covers the variable padding after useful content explicitly. T18a remains retired; T36 covers the revised minimum count explicitly. T32a is retired because changing encryption mode between different block numbers is now permitted under optional policy. T33b remains retired: encrypted manifests carry a salt and tag, with an implicit nonce; T47 covers malformed plaintext manifests.

## 5. Encryption

Every case rejects; no failed encrypted block's plaintext reaches candidate storage or manifest parsing. Earlier provisional chunks may have been written. Re-sign changed manifests so signature checks pass; retain old tags for AAD-mutation cases. Valid image tags do not bind a unique manifest; E4 can reach final region-digest rejection after successful decryption.

| ID | Case | Stage |
| --- | --- | --- |
| E1 | Change chunk tag | GCM |
| E3 | Flip ciphertext, keeping original tag | GCM |
| E4 | Change a signed region digest and re-sign a plaintext manifest, retaining image ciphertext/tags; for an encrypted-manifest variant rebuild all encrypted blocks with a fresh salt | Plain; valid image tags do not bind the signed manifest |
| E5 | Unknown provisioned AES-key label | AESKey |
| E6 | Signed-only package under firmware-required or all-block-required policy | Policy |
| E7 | Relabel image ciphertext as plaintext (flags 8), zero transport master-key ID/salt/tag, retain original plaintext manifest/signature; optional-encryption policy | Plain; provisional ciphertext writes cannot authorize firmware |
| E8 | Observe failed encrypted path | GCM; no signed-only fallback |
| E9a | Omit `SUF2-PACKAGE-BLOCK-AEAD` prefix from AAD | GCM |
| E9b | Use manifest bytes instead of the specified transport-field/index/length AAD | GCM |
| E10 | Derive K_pkg from K2 while carrying K1's ID | GCM |
| E11 | Move valid ciphertext, salt and tag to another chunk index | GCM; both implicit nonce and AAD bind the index |
| E12 | Change signed length and transport final U consistently, retain original tags | GCM |
| E13 | Crypto library emits plaintext before rejecting the tag | GCM; output never reaches storage or diagnostics |
| E14 | Change transport flags, AES-key ID or count without recomputing tag, with otherwise bounded consistent headers | GCM or earlier format/policy/key/bounds rejection |
| E15 | Send plaintext image chunks before manifest under firmware-required or all-block-required policy | Policy; reject before writes |
| E16 | Buffer-first strategy only: receive a complete encrypted package containing one bad tag; repeat with bad manifest tag | Collected does not imply authenticated; processing rejects before releasing the failed block's plaintext, parsing a failed manifest or committing |
| E17 | Encrypted package sent to a device whose policy accepts only signed-only packages (no AES key provisioned) | Policy or AESKey; no plaintext candidate writes |
| E18 | Shift image target addresses within allowed ranges, retain original tags and send an image block before the manifest | GCM; target address is bound by AAD, no failed chunk plaintext released |
| E19 | Corrupt encrypted manifest ciphertext, salt or tag | GCM or earlier salt association, before manifest parsing or signature verification |
| E20 | Plaintext manifest under all-block-required policy, with every image chunk encrypted | Policy before manifest parsing; firmware-only encryption does not satisfy all-block policy |
| E21 | Only some image chunks encrypted under firmware-required policy; repeat with encrypted manifest | Policy before any offending plaintext image write; one encrypted block does not satisfy whole-image policy |
| E22 | Authenticate manifest using old chunk AAD, or encrypt image i using zero-based slot index i - 1 rather than global blockNo i | GCM; the exact domain, typed flags and global index are required |
| E23 | Move encrypted manifest content to an image index or vice versa, retaining salt/tag and otherwise bounded typed fields | GCM; implicit global nonce, typed flags and address/offset bind the role |
| E25 | Fully encrypted package with valid GCM tags, but an invalid manifest signature | Sig before authorization; GCM does not replace signing |
| E26 | Use earlier `SUF2-BLOCK-AEAD`, `SUF2-MAPPED-BLOCK-AEAD` or `SUF2-REGION-BLOCK-AEAD` domain with otherwise correct current headers and plaintext | GCM |
| E27 | Change an encrypted image block's outer family F1 to F2 without recomputing its tag; deliver it before the manifest on protected target F2 so filtering passes | GCM; outer family remains bound by AAD independently of the later signed-family check |
| E29 | Change the salt with original ciphertext/tag retained; repeat by changing the salt consistently in every encrypted block | GCM or earlier association failure; KDF and AAD use the actual salt |
| E30 | Use K_master directly for GCM, wrong HKDF hash/info/output length, or skip Extract with otherwise valid headers | GCM; exact derived-key construction is required |
| E31 | Encrypt image block 1 with a big-endian block-number nonce or with nonzero trailing nonce bytes | GCM; nonce layout is little-endian u32 followed by eight zeros |
| E32 | Copy ciphertext/tag from another fresh-salt package, relabel its salt to the current session's salt, preserving otherwise matching transport fields | GCM; early salt matching cannot make foreign ciphertext valid |
| E33 | Flip only the encrypted manifest/image type bit with original ciphertext/tag retained, leaving its global index unchanged | Format before lookup/derivation/decryption due to mandatory type/index agreement; no release or writes |

E2 is retired: there is no serialized nonce to mutate; E29 and E31 cover salt mutation and incorrect implicit nonces. E24 remains retired: the salt is not the former package identifier. Signature, manifest structure, exact coverage and all region digests remain mandatory.
E28 is retired: encrypted key ID zero now fails structural validation regardless of provisioning; T60 covers that rule.

## 6. Platform integration and assurance

These require platform fixtures and are not hardware evidence merely because simulations pass. DG refers to [design-guidelines.md](../implementers/design-guidelines.md); TC to [trust-chain.md](../reference/trust-chain.md).

| ID | Case | Expected |
| --- | --- | --- |
| B1 | Candidate fails while an application is installed | No candidate commit; preserve old image with staging/inactive policy, or documented independent recovery after destructive writes |
| B2 | Interrupt each receive/write/journal/commit boundary | No partial/unverified boot; safe recovery |
| B3 / B4 | Modify installed byte / retained manifest | No boot |
| B5 | No eligible valid image | Trusted recovery |
| B6 | Request update mode without valid package | No unauthorized execution |
| B7 | Provide valid package after update request | Commit after final verification; boot checks still apply |
| B8 | Old but correctly signed image | Accept unless separately documented rollback policy rejects |
| B9 | Mutate verified source before copying or candidate before commit | Reject/re-verify; changed image never becomes bootable |
| B10 | Inspect interface outputs | No keys or provisional plaintext exported |
| B11 | Forge/corrupt journal | Cannot skip checks or authorize incomplete image |
| B12 / B13 / B14 | Change policy through metadata / bypass via recovery / bypass via update request | No authorization or protected-state bypass |
| B15 | Variable-length signed manifest retained separately from installed regions, with gaps between them | Valid boot; hash each exact signed range, not padding or gaps |
| B16 | Encrypted install retains only the signed region manifest and installed plaintext at final addresses | Valid boot without ciphertext, salt, nonce, tag, master/package keys or reception chunk map |
| B17 | Trace image writes with validated addresses under direct and staging/inactive-slot policies, with images arriving before manifest zero | Direct writes use validated image `targetAddr`; fixed slots use S x (i - 1); manifest zero selects separate bootloader-chosen storage, never a flash destination |
| B18 | Withdraw product/B or any included address range from boot policy | No boot |
| B19 | Enable firmware-required or all-block-required policy after signed-only install | Existing valid image still boots; policy governs new transfers |
| B20 | Production trust configuration with public test signing key | Reject test-key-authorized package |
| B21 | Replace retained low-S with equivalent high-S | No boot |
| B22 | Correctly signed zero-length manifest | No boot |
| B25 | Direct receive into inactive slot, then fail/reset | Old eligible slot preserved; candidate remains ineligible |
| B26 | Direct destructive receive, fail/reset after first overwrite | Old application may be lost; independent trusted recovery accepts a fresh authorized transfer |
| B27 | Interrupt between final verification and eligibility commit | No unverified boot; commit state cannot bypass boot verification |
| B28 | Interrupt each region, manifest, destination-association and eligibility persistence separately | Eligibility never becomes durable before all matching verified bytes and exact signed region manifest; incomplete commit cannot authorize boot |
| B29 | Installation recovery supported: reset during copy/commit, then repeat with candidate/manifest/required staging-map corruption or changed policy | Re-authenticate candidate and manifest and revalidate needed local storage mapping under current policy before resuming; never trust journal progress as authorization |
| B30 | Stage sparse regions in local slots, then install and boot | Mapping preserves every authenticated target address; do not treat B + packed data offset as the destination |
| B32 | Change a retained signed region start/length while keeping included bytes and original signature unchanged | No boot through structure/policy or signature failure |
| B34 | Change an included byte in a remote secondary region after installation | No boot; verification covers every included region |
| B35 | Change an excluded gap byte | No region-digest effect; independently enforced gap policy still applies, and no unauthenticated executable gap may become authorized |
| B36 | Layout leaves executable application content in an unverified gap without an independently trusted mechanism | Reject under platform boot policy; no verified-boot claim |
| B37 | Discard reception chunk descriptors after verified installation; boot each valid R = 1 ... 4 manifest under one R_max = 4 fixture | Valid boot using only the signed region table within fixed capacity; inconsistent M/R or missing entries fail boot |
| B38 | Correctly signed retained manifest exceeds R_max/M_max, has inconsistent M/R or violates configured section start/length constraints | No boot; the protected cap/policy does not change to match retained metadata |
| B39 | Valid retained signed manifest for F1 presented at boot on protected target F2, with the same accepted product, signing key, bytes and ranges | No boot without transport headers; the signed familyID must match protected boot configuration |
| B40 | Platform storage encryption supported: store the image and retained manifest encrypted, repeat with either one encrypted alone, across supported transit modes | Same signed fields and plaintext region digests; valid commit and boot through the exact decrypted manifest and installed execution view, without SUF2 transit keys at boot |
| B41 | Platform storage encryption supported: supply stored image ciphertext rather than the decrypted execution view to hashing; then change an included decrypted byte or switch execution to a different decryption view after verification | No boot; ciphertext hashing cannot satisfy plaintext verification, modified plaintext fails its signed digest, and execution cannot use an unchecked view |
| B42 | Platform storage encryption supported: fail a manifest/image decryption read or make required platform decryption state unavailable; interrupt persistence of that state before commit | Report failure; no authorization or boot without recoverable plaintext views; incomplete persistence cannot establish boot eligibility |

B23 (numeric version check), B24 (reserved bytes), B31 and B33 (mandatory separate chunk-map retention) are retired. B37 covers region-table boot verification. Journal-specific parts apply only to integrations using a journal. B40-B42 apply only to platforms supporting independently managed storage encryption and do not specify its cipher or key format. Test every supported storage strategy, and mark unsupported strategies N/A with a reason.

## 7. Producer and signing-pipeline tests

Use test-only master keys and fixture randomness, never product key material.

| ID | Case | Expected |
| --- | --- | --- |
| PR3 | Test signer returns high-S | Normalize to valid low-S |
| PR4 | One-to-four regions; none, firmware-only, all-block and selective encryption | One manifest-typed M-byte block at byte offset zero; signed regions and exact coverage; flags 8/9/10/11, HKDF and `SUF2-PACKAGE-BLOCK-AEAD` with global b and salt; plaintext zero placeholders and correct padding |
| PR5 | Equivalent addressed bytes split into different source-record boundaries or arrival orders, with identical creation metadata, familyID, security_version and keys | Identical maximal region table, raw digests and signed fields across packers; signatures need not be byte-identical |
| PR6 | Loaded bytes in separate application/data/configuration regions, or overlapping records | Preserve all non-overlapping included bytes without implicit filling/rebasing/discard; reject overlaps; special-region authorization remains a receiver/platform decision |
| PR7 | Two one-byte regions separated by a numerical span larger than the host's included-byte limit | Three SUF2 blocks, two map entries and L = 2; no span-sized allocation or filler data |
| PR8 | Re-split the same addressed bytes using different valid chunk lengths | Recompute transport N/numbering, generate a fresh salt and rebuild every encrypted block; region table and signed manifest can remain unchanged |
| PR9 | Duplicate signing IDs or duplicate AES IDs assigned to different keys in one device configuration | Reject ambiguous provisioning within that namespace; no default or first-match selection |
| PR10 | Producer/provisioning inputs use negative key IDs, values above 0xFFFFFFFF or zero for signing/encrypted master-key selections or assignments | Report invalid input; no truncation, wraparound, default-key selection or unsigned/plaintext fallback |
| PR11 | Product text longer than 12 characters or creator text longer than 15, or either containing null/control/non-ASCII characters | Report invalid input; preserve case/spaces without truncation or replacement; full 12-byte product name and empty names are valid |
| PR12 | Five maximal regions, or more than the target's documented R_max, even with very small lengths | Report unsupported region count without gap filling, merging nonadjacent ranges or discarding loaded bytes |
| PR13 | Creator/timestamp values changed, including empty/zero and timestamp above 32-bit range | Encode exactly and sign new metadata; no identity, freshness or rollback authorization inferred |
| PR14 | Fixture CSPRNG supplies fresh 16-byte salts across two independent producers, then fails; user attempts salt/nonce overrides | One salt per encrypted run repeated in its encrypted blocks; report RNG failure without a fallback salt or successful output; overrides refused |
| PR15 | Independent HKDF-SHA-256 vectors with known test master/salt, exact info and L = 32 | Extract/Expand output agrees across producers and receiver; no direct use of K_master for GCM |
| PR16 | Nonce indices 0, 1, 0x01020304 and 0xFFFFFFFE; attempt negative/overflow indices or a second encryption of one index | Exact 12-byte little-endian-index/zero-tail nonces; reject invalid inputs or repeated encryption without wrapping |
| PR17 | Fail encryption partway through; change content, signature, key label, coverage or chunking; separately copy/retransmit completed output | Discard failed/changed encryption context and regenerate every encrypted block with a fresh salt; exact copies retain original ciphertext without re-encryption |
| PR18 | Two producers independently encrypt packages under the same master key, with distinct fixture-generated salts and no shared ledger | Distinct K_pkg values; the same block numbers can recur across packages without key/nonce reuse; no global block-invocation counter required |
| PR19 | Attempt a nonzero manifest index, image index zero, separate per-type numbering or two manifests | Emit only manifest zero/images 1 ... N with matching typed flags and distinct global nonce indices; report invalid placement/count or repeated index before encryption |
| PR20 | security_version 0, 1 and 0xFFFFFFFF; attempt negative/overflow values or change a valid signed value | Encode exact u32 at header offset 48; report invalid input without wrap/truncation; changed value requires new signing and fresh encrypted output, not timestamp inference |
| PR21 | Build for F1/F2; attempt negative/overflow family IDs or repackage one signed manifest for another family | Encode familyID as u32 at signed-header offset 52 and in every outer header without truncation/wrap; changing family requires new signing and fresh encrypted output |

PR1 and PR2 are retired: random transmitted nonces and the direct-key shared invocation ledger no longer apply. PR14–PR18 cover the derived-key replacement.

## 8. Robustness activities

- Fuzz block/manifest parsing and sessions under fixed limits; no crash, unchecked writes, unauthorized commit or unbounded state.
- Exercise filesystem partial writes, rewrites and unrelated sectors; only complete validated sectors enter block processing.
- Exercise real flash alignment and interruption under each declared storage policy.

## 9. Vector plan

Publish test-only vectors for every permitted region count under the fixture cap and each encryption mode. Include complete transport bytes and decoded fields, exact manifest and image plaintext, all signed field values and region digests, signed-message hash and low-S signature, and the test-only key material and intermediate derivation, nonce, AAD, ciphertext and tag values defined by [section 7](suf2-specification.md#7-cryptographic-construction). Derive layout and lengths from the specification rather than a second schema here.

Include manifest-last delivery, rejected wrong type/index or encrypted zero ID, bounded N-slot staging, one cached derivation, same-tag conflicting originals, fresh-salt re-chunking without new signing authorization and deferred processing. The same valid package must support buffer-first and incremental receivers; write timing is strategy-specific. Future fragmentation cases are not accepted vectors for this profile.

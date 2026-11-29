# SUF2 conformance test catalogue

Draft checks for the [SUF2 specification](suf2-specification.md). These are intended cases, not executed evidence. Test IDs are retained where applicable; obsolete cases are retired rather than reused.

This catalogue follows the per-block encryption revision (transport flags 2/3,
encrypted manifests and `SUF2-BLOCK-AEAD`). Current firmware and CLI packers
implement the previous transport draft. Dashboard tests cover selected revised
encrypted output behaviors, but not the shared lifetime budget or this complete
catalogue. Neither set of results establishes full revised conformance.

## Reporting results

Record each case as **Pass**, **Fail**, **N/A** with a reason, or **Not run**. Report portable checks (sections 1-5), platform checks (section 6) and producer-pipeline checks (section 7) separately. Record the exact contract, processing strategy and destination policy.

Run common cases under every supported strategy. Buffer-first reception is conformant: general cases must not require decryption or plaintext writes before the receiver chooses to process blocks. Mark strategy-specific cases N/A only when that strategy is not supported.

- **Accept:** the manifest signature, local policy, chunk checks and final image hash all pass; boot eligibility may be committed.
- **Reject:** fail the session, report the cause and never commit the candidate. The old application is unchanged if destructive writes have not begun; otherwise the documented recovery policy applies.
- **Ignore:** no session change or error, for unrelated sectors or identical blocks after collection closes.
- **Drop and report:** discard incoming SUF2 input without changing a Collected, Verifying, Committed or Failed session.
- **Incomplete:** the manifest or chunks are missing; no candidate commit. A reset discards reception completeness.
- **No boot:** do not execute the application; enter trusted recovery.

## Fixtures and stages

| Setting | Fixture |
| --- | --- |
| Product IDs | P1 and P2 accepted; P3 rejected |
| Execution bases | `0x08000000` and `0x08010000` |
| Maximum image | 4,096 bytes; needs 16 image chunks and one manifest block |
| Local block limit | 33 including manifest; an 8,192-byte image uses exactly 33 blocks but exceeds image policy |
| Storage | Capacity for 32 x 256 candidate bytes plus bounded manifest/completeness/conflict metadata; buffer-first fixtures additionally retain up to 33 x 512 transport bytes |
| Encryption policy | Optional encryption unless a case specifies firmware-required, all-block-required or signed-only policy; B19 changes policy after installation |
| Keys | Published test-only signing keys A/B provisioned, C unprovisioned; AES K1/K2 provisioned |

Place every changed plaintext signed manifest in block 0 only and recompute the package identifier in every block, except association-conflict tests. Re-sign manifest mutations with A unless testing signatures. Encryption choices do not change the signed manifest and never require re-signing. Recompute block tags, including an encrypted manifest's tag, when needed to reach a signature or final-digest test; preserve old tags when testing AAD binding. Do not use production keys.

Set block 0's `targetAddr` to zero and each image block's address to execution base + 256 x k. When changing the manifest's execution base, update image addresses and recompute tags unless testing an address mismatch.

The harness observes block receipt, chunk processing, session state, candidate writes and durable commits. Unless a case names buffer storage, "write" means a plaintext candidate write. Timing-sensitive cases need explicit hooks.

| Stage | Check |
| --- | --- |
| Block | Fixed local bounds before writes |
| Format | UF2/transport layout, flags 2/3 and per-block key identifier, useful length, zero nonce/tag in plaintext blocks, content padding and reserved zero tail |
| Struct | Manifest, reserved bytes, recomputed package ID, signed length/count reconciliation and image addresses versus signed execution base |
| Session | Candidate association and duplicate conflicts |
| Policy | Product, execution base, image/storage size and encryption requirement |
| SigKey / Sig | Provisioned signing-key selection / signature verification |
| AESKey / GCM | Provisioned AES-key selection / per-block tag verification, including encrypted block 0 |
| Plain | SHA-256 of complete plaintext storage versus signed digest |
| Storage | Write/read/erase/program failure |

Transport bounds and session association precede buffering. Local image bounds, encryption policy and GCM checks precede plaintext writes. Manifest checks may follow provisional writes, but must precede authorization. Final Plain checks follow manifest verification and successful processing of every chunk.

## 1. Valid packages

| ID | Case | Expected |
| --- | --- | --- |
| V1 | Signed-only one-chunk image (`numBlocks = 2`, including manifest) | Accept |
| V2 | Signed-only multiple chunks with a short last chunk | Accept |
| V3 | Signed-only image length is a multiple of 256 | Accept |
| V4 | Firmware-only encryption: plaintext manifest and every image chunk encrypted with valid nonces/tags | Accept under optional or firmware-required policy |
| V5 | Reverse arrival order | Accept |
| V6 | Shuffled order, with manifest block 0 arriving last | Accept; buffering until manifest arrival or full collection is permitted |
| V7a | Duplicate one block, withhold another, then send it | Incomplete, then Accept; no duplicate rewrite or completeness increment |
| V7b | Every block repeated identically | Accept without duplicate flash writes |
| V8 | Interleaved unrelated sectors | Ignore unrelated sectors; Accept |
| V9 | Signed-only image of 4,096 bytes | Accept |
| V10 | Encrypted short last chunk | Accept; exclude zero padding from GCM and plaintext hash |
| V11 | Provisioned signing key B | Accept |
| V12 | Product P2 and execution base `0x08010000` | Accept |
| V13 | Provisioned AES key K2 | Accept |
| V14 | Incremental strategy only: receive/decrypt encrypted chunks directly to candidate flash | Accept within declared buffer/metadata bounds; no complete ciphertext image retained |
| V15 | Repackage the same signed manifest and plaintext with a different AES key or as signed-only under optional-encryption policy | Accept; encryption metadata is transport-only, manifest/signature unchanged |
| V16 | Buffer-first strategy only: retain the full signed-only or encrypted package, then verify/process it | Accept; no plaintext writes required during collection; verify actual final destination before commit |
| V17 | Encrypted-staging strategy only: retain reordered blocks and defer decryption until collection closes | Accept; retain required transport metadata and recheck it during processing |
| V18 | Fully encrypted package, including block 0, with valid per-block GCM and signature | Accept under optional, firmware-required or all-block-required policy |
| V19 | Selected image blocks encrypted and others plaintext; repeat with plaintext and encrypted block 0 | Accept under optional policy; same final plaintext digest and signing authorization |
| V20 | Only block 0 encrypted; all image chunks plaintext | Accept under optional policy; encrypted metadata alone provides no image confidentiality |
| V21 | Plaintext blocks arrive before the first encrypted block, then mixed remaining blocks with one AES-key ID | Accept under optional policy; plaintext zero key IDs do not establish or change the AES-key selection |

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
| S9a / S9b | Nonzero reserved byte at the first / last reserved offset, 80 / 191 | Struct |
| S10 | Product P3 | Policy |
| S11a | Execution base outside policy | Policy |
| S11b | Image length 4,097 (18 blocks including manifest, within block limit) | Policy |
| S11c | Image length 8,192 (33 blocks including manifest, exactly at block limit) | Policy |
| S12 | Image length zero | Struct |
| S13a / S13b | Count one above / below `1 + ceil(L / 256)` | Struct |
| S14 | Undefined transport flag | Format |
| S15b | Signed-only transport with nonzero encryption-key ID | Format |
| S15c / S15d | Signed-only block with nonzero nonce / tag | Format |
| S16 | Encrypted transport with zero encryption-key ID | Format |
| S17 | Wrong manifest magic | Struct |
| S18a | Sign without `SUF2-MANIFEST` domain prefix | Sig |
| S18b | Double-hash signed message | Sig |
| S18c | Little-endian signature integers | Sig |
| S19 | Derive signing-key ID from compressed public key | SigKey |

Repeat the reserved-byte check for every interior offset in 80-191. S9a/S9b cover the boundaries of the single manifest reserved range.

S8, S15a, S20 and S21a/S21b are retired: their separate fields or reserved slots no longer exist.

For S1 use otherwise valid changes to product ID, execution base, image length within the last chunk, signing-key ID and plaintext digest. Keep transport lengths consistent with changed L. Reserved bytes and magic are structure cases, not signature-only cases. AES-key IDs and encryption flags are transport fields, not signed fields.

## 3. Image integrity

| ID | Case | Expected | Stage |
| --- | --- | --- | --- |
| I1 | Flip signed-only image data | Reject before commit | Plain |
| I2 | Omit last chunk, then send it | Incomplete, then Accept | — |
| I5 | Signed incorrect plaintext digest, with correctly encrypted/tagged chunks bound to that manifest | Reject before commit | Plain |
| I6 | Flip ciphertext with original tag | Reject before plaintext write | GCM |
| I7 | AES-key holder creates valid chunks for an unauthorized plaintext under a legitimately signed manifest | Reject before commit despite valid tags | Plain |
| I8 | Correctly received chunks, but corrupt candidate flash before final verification | Reject before commit | Plain |

I4 (stored-digest check preceding AES-key selection) is retired. There is no stored-image digest. I3 remains among block-bounds cases below.

## 4. Transport and receiver

| ID | Case | Expected |
| --- | --- | --- |
| T1 | Different original block for an already received index, including same plaintext with different nonce/tag | Reject conflicting duplicate |
| T2 | Candidate Beta block during Alpha collection | Reject; no silent switch |
| T3 / T17 | Conflicting count before / after manifest block 0 arrives | Reject; provisional count must match session and signed length |
| T4 | Swap chunk content between indices, retaining otherwise valid fields | GCM Reject if encrypted; Plain Reject if signed-only |
| T5a / T5b / T5c | Clear `not main flash` / extra flags / nonzero block 0 `targetAddr` | Reject Format |
| T6a | Payload size other than 476 | Reject Format |
| T6c / T6d | Nonzero final padding when last chunk arrives first / later | Reject immediately, before candidate write |
| T7a / T7b / T7c | Wrong first / second / end UF2 magic | Ignore without session change |
| T8 | Highest-numbered block first, pause, then send rest | Incomplete, then Accept |
| T9 | Fail, reset locally, then send valid package | New session Accepts |
| T10 | Receive part, reset, then send only previously missing chunks | Incomplete; no old completeness reused |
| T11a | Derive count/offsets for `L = 0xFFFFFFFF` | No arithmetic wraparound or out-of-bounds write |
| T11b | Execution-range arithmetic with base `0xFFFFFFF0`, length `0x20` | Reject overflowing useful address range before plaintext writes; no wraparound |
| T12 | 100 receive/fail/reset cycles | Bounded buffers, fingerprint/bitmap and storage use; no growth |
| T13a / T13b | Plain UF2 for own MCU family / family-present flag clear | Ignore; no fallback authorization |
| T14 | Send more blocks in failed session before reset | Drop and report; remain failed |
| T15 | Identifier computed over unsigned bytes only, or stale after manifest mutation | Reject Struct |
| T16 | Identical then different block in each of Collected, Verifying and Committed | Ignore identical; drop/report other; retained package and candidate unchanged |
| I3 | `blockNo = numBlocks` | Reject before writes |
| T18b | `numBlocks = 34` | Reject before writes |
| T18c | `blockNo >= numBlocks` | Reject before writes |
| T18d / T18e | `numBlocks = 0` / `0xFFFFFFFF` | Reject before writes |
| T19 | New/malformed blocks during final verification or commit | Drop/report without changing candidate |
| T20 | Malformed first SUF2 block passing count bounds | Reject without candidate writes |
| T21 | Reset during final verification | Old session cannot commit; fresh session repeats all checks |
| T22 | Incomplete package, close or timeout, then fresh complete copy | No incomplete commit; fresh copy Accepts |
| T23 | Same claimed package ID but different manifest bytes in block 0 or its duplicate | Reject; association is not ID-only |
| T24 | Candidate storage operation fails | Report Storage failure; do not mark chunk received or commit |
| T25 | Out-of-order 256-byte chunks sharing flash erase/program boundaries | Preserve every previously received chunk; final image matches |
| T26 | Final hashing observed with shuffled arrival | Read candidate bytes in image order, not arrival order |
| T27 | Block fingerprint/read operation fails during duplicate handling | Report failure, not duplicate success |
| T28 | Send every image chunk without a manifest, then close/reset/reboot | Buffering or provisional writes allowed; no commit/boot; reset discards completeness |
| T29 | Send chunks first, then a bad signature, wrong product/base or mismatched signed length | Reject during processing; no commit/boot; buffer-first need not write plaintext; documented recovery applies to any earlier writes |
| T30 | Pre-manifest chunk count implies minimum image length above local limit, or offset/U exceeds local image/storage limits | Reject before offending write; no arithmetic wraparound or protected-region writes |
| T31 | Manifest received late; inspect installed retained-manifest storage before candidate authorization | Installed manifest unchanged; received manifest remains provisional |
| T32b | Change AES-key ID between encrypted blocks mid-session | Reject association conflict |
| T33a | Manifest U other than 256 | Reject Format |
| T34a / T34b | Non-final image U other than 256 / final U zero or above 256 | Reject before writes |
| T35 | Claimed U passes transport checks but disagrees with late signed L | Reject before commit; earlier provisional writes remain ineligible |
| T36 | `numBlocks = 1` | Reject before writes; package requires manifest and nonempty image |
| T37a / T37b | Nonzero reserved tail at data[324..475] in manifest / image block, including before manifest arrival | Reject Format before content processing or image writes |
| T38 | Buffer all blocks while withholding chunk processing | Collected, not Committed; receipt alone cannot authorize the image |
| T39 | Malformed incoming SUF2 block after collection closes, followed separately by retained-input or storage failure | Incoming block is dropped/reported without interrupting processing; internal failure before commit enters Failed |
| T40 | Corrupt a cached block after receipt and before processing | Recheck cached input; reject any failed structure, association, GCM or final-hash check; no commit |
| T41 | Future-contract fixture using a different family ID, with image blocks first | Ignore before candidate writes; manifest arrival is not needed for discrimination |
| T42 | Image `targetAddr` smaller than 256 x k, or useful address range exceeds `0xFFFFFFFF` | Reject before buffering or plaintext writes; no arithmetic wraparound |
| T43 | Image addresses imply different execution bases during collection | Reject association conflict before retaining or writing the conflicting chunk |
| T44 | Consistent image addresses imply a locally allowed base different from the late manifest's signed base | Reject during manifest processing; no commit |
| T45 | Image-first input with an implied base or useful address range forbidden by local policy | Reject before plaintext writes; buffering may defer execution-policy checks |
| T46 | Previous-draft flags 0/1 in any block, including image-first delivery | Reject Format before candidate writes; no old-contract reinterpretation |
| T47 | Plaintext manifest (flags 2) with nonzero nonce or tag | Reject Format |
| T48 | Duplicate the same block number with equal plaintext but different encryption mode or nonce/tag | Reject conflicting duplicate; per-block choices do not relax original-block identity |

T6b (previous unused UF2 tail) remains retired; T37 covers the revised reserved-tail offsets explicitly. T18a remains retired; T36 covers the revised minimum count explicitly. T32a is retired because changing encryption mode between different block numbers is now permitted under optional policy. T33b is retired because an encrypted manifest now carries a nonce and tag; T47 covers malformed plaintext manifests.

## 5. Encryption

Every case rejects; no failed encrypted block's plaintext reaches candidate storage or manifest parsing. Earlier provisional chunks may have been written. Re-sign changed manifests and update package IDs so signature checks pass; retain old tags for AAD-mutation cases.

| ID | Case | Stage |
| --- | --- | --- |
| E1 / E2 | Change chunk tag / nonce | GCM |
| E3 | Flip ciphertext, keeping original tag | GCM |
| E4 | Change signed plaintext digest, retain original chunk ciphertext/tags | GCM |
| E5 | Unknown provisioned AES-key label | AESKey |
| E6 | Signed-only package under firmware-required or all-block-required policy | Policy |
| E7 | Relabel image ciphertext as plaintext (flags 2), zero transport AES-key ID/nonces/tags, retain original plaintext manifest/signature; optional-encryption policy | Plain; provisional ciphertext writes cannot authorize firmware |
| E8 | Observe failed encrypted path | GCM; no signed-only fallback |
| E9a | Omit `SUF2-BLOCK-AEAD` prefix from AAD | GCM |
| E9b | Use manifest bytes instead of the specified transport-field/index/length AAD | GCM |
| E10 | Encrypt with K2 while carrying K1's ID | GCM |
| E11 | Move valid ciphertext, nonce and tag to another chunk index | GCM |
| E12 | Change signed length and transport final U consistently, retain original tags | GCM |
| E13 | Crypto library emits plaintext before rejecting the tag | GCM; output never reaches storage or diagnostics |
| E14 | Change transport flags, AES-key ID or count without recomputing tag, with otherwise bounded consistent headers | GCM or earlier format/policy/key/bounds rejection |
| E15 | Send plaintext image chunks before manifest under firmware-required or all-block-required policy | Policy; reject before writes |
| E16 | Buffer-first strategy only: receive a complete encrypted package containing one bad tag; repeat with bad manifest tag | Collected does not imply authenticated; processing rejects before releasing the failed block's plaintext, parsing a failed manifest or committing |
| E17 | Encrypted package sent to a device whose policy accepts only signed-only packages (no AES key provisioned) | Policy or AESKey; no plaintext candidate writes |
| E18 | Shift all image target addresses to another locally allowed base, retain original tags and send an image block before the manifest | GCM; target address is bound by AAD, no failed chunk plaintext released |
| E19 | Corrupt encrypted manifest ciphertext, nonce or tag | GCM before manifest parsing or signature verification |
| E20 | Plaintext manifest under all-block-required policy, with every image chunk encrypted | Policy before manifest parsing; firmware-only encryption does not satisfy all-block policy |
| E21 | Only some image chunks encrypted under firmware-required policy; repeat with encrypted manifest | Policy before any offending plaintext image write; one encrypted block does not satisfy whole-image policy |
| E22 | Authenticate manifest using old chunk AAD, or use image index k instead of block number b | GCM; new domain and block role/index are required |
| E23 | Move encrypted block 0 content to image block 1 or vice versa while retaining nonce/tag and otherwise bounded fields | GCM; block number and target address bind content to its role |
| E24 | Decrypt a validly tagged manifest whose signed bytes do not recompute the claimed package ID | Struct before authorization; successful GCM does not authenticate the routing label as a signed manifest |
| E25 | Fully encrypted package with valid GCM tags and matching package ID, but an invalid manifest signature | Sig before authorization; GCM does not replace signing |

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
| B15 | Manifest stored apart, with padding after L bytes | Valid boot; hash exactly L bytes |
| B16 | Encrypted install retains only manifest and plaintext | Valid boot without ciphertext, nonce, tag or AES key |
| B17 | Trace image writes with validated UF2 addresses under direct and staging/inactive-slot policies | Direct writes use validated `targetAddr`; mapped writes use the corresponding local candidate offset; block 0 uses separate bootloader-selected manifest storage |
| B18 | Withdraw product/base from boot policy | No boot |
| B19 | Enable firmware-required or all-block-required policy after signed-only install | Existing valid image still boots; policy governs new transfers |
| B20 | Production trust configuration with public test signing key | Reject test-key-authorized package |
| B21 | Replace retained low-S with equivalent high-S | No boot |
| B22 | Correctly signed zero-length manifest | No boot |
| B24 | Correctly signed manifest with a nonzero reserved byte; repeat for each offset in 80-191 | No boot |
| B25 | Direct receive into inactive slot, then fail/reset | Old eligible slot preserved; candidate remains ineligible |
| B26 | Direct destructive receive, fail/reset after first overwrite | Old application may be lost; independent trusted recovery accepts a fresh authorized transfer |
| B27 | Interrupt between final verification and eligibility commit | No unverified boot; commit state cannot bypass boot verification |
| B28 | Interrupt image, manifest, destination-association and eligibility persistence separately | Eligibility never becomes durable before the matching verified image and exact manifest; incomplete commit cannot authorize boot |
| B29 | Installation recovery supported: reset during copy/commit after candidate verification, then repeat with candidate/manifest corruption or changed authorization policy | Re-authenticate stored candidate and manifest under current policy before resuming; transport blocks need not be retained or retransmitted; reject failed checks and never trust journal progress as authorization |
| B30 | Stage at an address different from the signed execution base, then install and boot | Storage mapping does not relocate execution; verified bytes are made available at the signed base before handoff |

B23 (numeric version check at boot) is retired. Journal-specific parts apply only to integrations using a journal. Test every supported storage strategy, and mark unsupported strategies N/A with a reason.

## 7. Producer and signing-pipeline tests

Use fixture randomness and reduced budgets; do not consume the real key-lifetime budget.

| ID | Case | Expected |
| --- | --- | --- |
| PR1 | Fixture CSPRNG returns distinct 12-byte nonces; user attempts nonce override | One nonce per encrypted block, including manifest; override refused |
| PR2 | Shared reduced ledger across two producers, discarded encryption and re-encryption retry | Each encrypted-block invocation counts, including manifest; plaintext blocks count zero; refuse at limit; copying/retransmission costs nothing |
| PR3 | Test signer returns high-S | Normalize to valid low-S |
| PR4 | Several chunks and short last chunk; none, firmware-only, all-block and selective encryption | One manifest block at address zero; image addresses equal execution base + 256 x k; per-block flags 2/3, zero key/nonce/tag for plaintext, canonical numbering/U, `SUF2-BLOCK-AEAD` with block number b, correct nonces/tags and zero padding |

## 8. Robustness activities

- Fuzz block/manifest parsing and sessions under fixed limits; no crash, unchecked writes, unauthorized commit or unbounded state.
- Exercise filesystem partial writes, rewrites and unrelated sectors; only complete validated sectors enter block processing.
- Exercise real flash alignment and interruption under each declared storage policy.

## 9. Vector plan

Publish test-only signed-only, firmware-only encrypted, fully encrypted and selectively mixed vectors with plaintext manifest bytes, signed-message hash, low-S signature, package ID, UF2 target addresses, transport headers, per-block AAD/nonces/tags, plaintext digest and expected storage/commit decisions. Include encrypted block 0, reverse-order delivery, manifest last or absent, duplicates, corruption and deferred processing. The same valid package must support buffer-first and incremental receivers; write timing is strategy-specific.

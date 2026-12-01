# SUF2 conformance test catalogue

Draft checks for the [SUF2 specification](suf2-specification.md). These are intended cases, not executed evidence. Test IDs are retained where applicable; obsolete cases are retired rather than reused.

The specification owns the region-table wire contract. This catalogue owns
fixture choices, mutations and expected outcomes, not another layout or
algorithm definition. Use the linked specification for unchanged fields and
the [prototype support status](../status.md) to distinguish
these intended cases from tests of earlier implementations.

## Reporting results

Record each case as **Pass**, **Fail**, **N/A** with a reason, or **Not run**. Report portable checks (sections 1-5), platform checks (section 6) and producer-pipeline checks (section 7) separately. Record the exact contract, processing strategy and destination policy.

The report covers native portable verification of frozen and Python-produced
packages; it is not full producer-pipeline coverage and does not report board
runtime, installation or hardware evidence. The [project status](../status.md)
records limited manual STM32H753 boot-flow checks, not full catalogue-case
results; RP2040, RP2350 and ESP32-S3 hardware validation remains unperformed.
PR9 is a producer/provisioning case, while B43-B45 are platform-storage cases;
none has full executed evidence. Removed board-demo simulations and unit
fixtures are not current evidence.

Run `python3 tests/firmware/native/report_conformance.py
build/tests-firmware/native/suf2_verify_package` to execute the native package
unittests and persist JSON evidence in the test build directory. The report
lists every catalogue ID it finds, the related unittest result where mapped,
and both an evidence disposition and a `full_case_disposition`. **Partial**
means only the named related assertion passed; the full case remains **Not
run**. Retired cases are **N/A**, and the report explicitly does not claim full
conformance. `SUF2_TEST_MAX_REGIONS` selects the report suffix, so default and
eight-region build trees retain separate
`suf2-conformance-evidence-4.json` / `suf2-conformance-evidence-8.json`
reports. The [native CMake test](../../tests/firmware/native/CMakeLists.txt)
already registers this helper as `suf2_package_verification`, passes the
build's `SUF2_TEST_MAX_REGIONS` setting and writes `conformance-report.json`.
The direct command above uses the default region-specific evidence filename.
The JSON `overall` is `partial` when the suite succeeds and `failure` otherwise;
a failed suite also exits nonzero. Neither value establishes a full-case pass.

### Existing implementation coverage

The following map identifies existing assertions related to catalogue cases.
It is not a substitute for a per-case result report. The native verifier's
default test policy is product `suf2 test`, target family `0x12345678`,
application base `0x10020000` and a 64 KiB image window; tests may override it.
The frozen fixtures use dashboard/WebCrypto signing, with test-only WebCrypto
transport reblocking for choices the dashboard UI does not offer. They use the published signing key
and public test-only `bytes(range(32))` master. Per-vector IDs are recorded in
the fixture: signing IDs 1, 7 and 0xFFFFFFFF, and master IDs 1, 13 and 0xFFFFFFFF.
These are alternate test mappings of public material, not production provisioning.

These are current-format host checks of package bytes, not `flash` or `ram`
installation strategies. They do not execute the ESP ROM crypto provider or
establish hardware behavior. Related catalogue
cases remain **Not run** against their full stated fixtures unless separately
reported; passing a subset must not upgrade the whole case to Pass.

| Related IDs | Existing test / fixture | Verified library assertion |
| --- | --- | --- |
| V1, V4, V18, V22, V33 | `test_frozen_packages_verify_every_region_without_boot_or_install_results`; `dashboard.json` | Signed, firmware-encrypted and fully encrypted frozen vectors authenticate and match every region digest when their region count fits the build; above-capacity vectors reject. Other counts and fragmentation boundaries remain separate cases |
| V19-V21, V28, V30 | `test_frozen_packages_verify_every_region_without_boot_or_install_results`; custom WebCrypto vectors | Selective and manifest-only encryption, full-capacity plaintext/encrypted image blocks, alternate/maximum key IDs, and mixed-encryption fragments splitting magic, count and region entries verify all digests. Other interleavings and fragmentation patterns remain separate cases |
| V30, E1, E3 | `test_alternate_key_ids_require_exact_authorized_mappings`, `test_full_capacity_image_last_byte_is_authenticated_or_hashed` | Unknown signing/master mappings reject even with the correct test key under another ID; changing the last useful byte of a full-capacity image block rejects in plaintext and encrypted transport |
| I1 | `test_python_cli_current_profile_packages_verify_with_portable_library` | Each image block in supported Python-produced one/two/eight-region packages is mutated independently: plaintext in signing-only mode and ciphertext in encrypted modes. Verification rejects each mutation; encrypted-tag changes also reject |
| T45 | `test_requested_product_family_and_image_window_are_enforced` | Product, family and image-window mismatches reject; the image-first ordering and write-safety conditions in the full case remain untested |
| V5 | `test_reverse_arrival_uses_global_indices_not_address_sorting` | Reversed package-block arrival authenticates and verifies coverage/digests; no storage or boot assertions |
| V53 | `test_manifest_hashes_the_domain_and_unsigned_bytes_once_before_verification`; `test_crypto_vectors.py` | Mocked exact domain/unsigned bytes and frozen WebCrypto message-hashing signature checked through the prehashed provider; other signature-construction variants remain separate cases |
| T51 | `test_image_index_order_is_not_repaired_by_sorting_addresses` | Valid signed-only two-chunk package accepts; swapping its image indices rejects canonical coverage |
| T18c, T18d, T18e, T36 | `test_package_block_count_boundaries_and_indices_are_enforced` | A frozen two-block package accepts; zero, one, mismatched and maximum counts or an out-of-range image index reject |
| I9, T49, T54 | `test_fragment_gaps_and_overlaps_reject_selectively_encrypted_packages` | Shortening useful data rejects coverage; moving its address rejects exact coverage; moving it across the next chunk rejects overlap |
| S2a-S2d, S3b | `test_manifest_signature_scalar_boundaries_reject_before_provider_calls` | Zero r/s, r/s equal to the order, and the smallest high-S reject without provider calls; maximum permitted r/low-S reach authentication; mocked provider |
| S1, E1, E3 | `test_signature_plaintext_and_encrypted_tag_mutations_are_rejected` | Changed signature, image plaintext, GCM tag and ciphertext cannot produce a successful package verification |
| S28-S30 | `test_manifest_requires_exact_length_and_bounded_regions`, `test_manifest_rejects_adjacent_overlapping_empty_and_wrapping_regions`, `test_manifest_validates_name_encodings` | Exact length, region ordering/bounds and name constraints reject before publishing views; portable API with mocked provider |
| V36, V42 | `test_encrypted_contexts_derive_independently_and_bind_zero_salt`, `test_failed_derivation_is_not_retried_until_explicit_reset` | Zero salt is not unset; contexts bind independently; derivation failures latch and are not retried; mocked provider |
| T32b | `test_session_count_and_encrypted_key_id_cannot_change_after_binding` | Changed encrypted key ID or block count rejects association conflict before reuse; mocked provider |
| E6 | `test_session_firmware_required_policy_allows_plaintext_manifest_but_not_image` | Firmware-required policy accepts plaintext manifest but rejects plaintext image; all-block-required policy remains a separate case |
| E17 | `test_encryption_requires_the_selected_master_and_exact_key_file` | Encrypted package rejects when the selected master key is unavailable; no install or candidate-write behavior is tested |

Sources: [portable manifest cases](../../firmware/suf2/tests/test_suf2_manifest.c),
[portable session cases](../../firmware/suf2/tests/test_suf2_session.c),
[native package cases](../../tests/firmware/native/test_package_verification.py),
[prehashed provider checks](../../tests/firmware/native/test_crypto_vectors.py)
and [frozen dashboard vectors](../../tests/firmware/vectors/dashboard.json).
The provider checks also exercise malformed/off-curve public points and
repeated valid/invalid GCM tags at several update splits; allocation-instrumented
builds check cleanup after every operation. They do not execute platform ROM.
The [fuzz entry](../../tests/firmware/fuzz/fuzz_suf2.c) also checks raw
manifests, block sequences and region hashing. Its fixed-key smoke test
requires successful signature verification and GCM authentication. Assertions
check unchanged outputs on failure, unchanged session state for invalid
arguments/ignored traffic, and rejection latching until explicit clear. Bounded
campaigns are robustness evidence, not conformance-case passes.

Run common cases under every supported strategy. Buffer-first reception is conformant: general cases must not require decryption or plaintext writes before the receiver chooses to process blocks. Mark strategy-specific cases N/A only when that strategy is not supported.

Run duplicate cases under every declared comparison method. Authenticated readback applies only after successful original-block processing and with its stable original view/context; use originals or fingerprints for unprocessed buffered blocks. Record the selected method and any method-specific N/A reason.

- **Accept:** the manifest signature, local policy, chunk checks and final image hash all pass; boot eligibility may be committed.
- **Reject:** fail the session, report the cause and never commit the candidate. Installed application bytes remain unchanged if destructive writes have not begun; this does not guarantee boot eligibility if the platform invalidated it earlier. Otherwise the documented recovery policy applies.
- **Ignore:** no session change or error, for unrelated sectors or any incoming block while Collected, Verifying or Committed; no incoming-triggered authentication or stored-data readback.
- **Drop and report:** discard incoming SUF2 input while reporting the existing Failed state, without further processing.
- **Incomplete:** the manifest or chunks are missing; no candidate commit. A reset discards reception completeness.
- **No boot:** do not execute the application; enter trusted recovery.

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
| Storage | Capacity for 32 image slots with stride S = 432 and a validated global-index-to-slot map, manifest storage bounded by M_max and fragment descriptors; buffer-first fixtures retain up to 33 complete blocks unless a case raises trusted limits |
| Chunk sizes | Local image C = 256 and manifest-fragment C_manifest = 432 unless a case changes them; apply independent manifest-range limits under [sections 5](suf2-specification.md#5-package-layout) and [6](suf2-specification.md#6-manifest) |
| Payload size | Normally 300 for 256-byte content; use the declaration and padding rules in [section 3](suf2-specification.md#payload-size) unless a case mutates them |
| Encryption policy | Optional encryption unless a case specifies firmware-required, all-block-required or signed-only policy; B19 changes policy after installation |
| Keys | Published test-only signing keys A/B provisioned with IDs 1 / 0xFFFFFFFF, C unprovisioned with ID 2; test-only 32-byte master keys K1/K2 provisioned with IDs 1 / 0xFFFFFFFF in a separate namespace; these are fixture assignments, not IDs or master-key roles in current prototype bundles |
| Encryption context | Fresh fixture-generated salt per run; derive keys, nonces, AAD and plaintext placeholders under [section 7.2](suf2-specification.md#72-independent-block-encryption) and [section 3](suf2-specification.md#suf2-payload) |

Place changed manifest bytes only in manifest-typed fragments at their declared offsets. Re-sign mutations with A unless testing signatures, then re-fragment the exact serialized bytes. Encryption choices alone do not change signing.

For valid changed encryption runs, use a fresh salt and rebuild every encrypted block, including all encrypted manifest fragments. Retain old tags deliberately for negative AAD/ciphertext mutations. Manifest bytes do not themselves enter image AAD. Do not use production keys.

Construct the manifest, block roles, lengths and numbering under [sections 5](suf2-specification.md#5-package-layout) and [6](suf2-specification.md#6-manifest), within the trusted fixture limits. Use the expected target family in signed and transport context. Recompute digests/signatures for changed signed data unless testing a mismatch. Re-chunking may reuse signing but requires fresh-salt complete re-encryption. Do not fill gaps, restart numbering by type or derive all addresses from one base.

A test harness for these cases should observe block receipt, chunk processing,
session state, candidate writes and durable commits. Unless a case names buffer
storage, "write" means a plaintext candidate write. Timing-sensitive cases need
explicit hooks.

For valid sparse fixtures, excluded bytes are non-executable or checked by an
independently trusted platform mechanism. B36 removes that guarantee to test
rejection; acceptance of sparse input alone is not a verified-boot claim.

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
| V13 | Provisioned master key K2 | Accept |
| V14 | Incremental strategy only: receive/decrypt encrypted chunks directly to candidate flash | Accept within declared buffer/metadata bounds; no complete ciphertext image retained |
| V15 | Repackage the same signed manifest and plaintext with a different master key or as signed-only under optional-encryption policy | Accept; encryption metadata is transport-only, manifest/signature unchanged |
| V16 | Buffer-first strategy only: retain the full signed-only or encrypted package, then verify/process it | Accept; no plaintext writes required during collection; verify actual final destination before commit |
| V17 | Encrypted-staging strategy only: retain reordered blocks and defer decryption until collection closes | Accept; retain required transport metadata and recheck it during processing |
| V18 | Fully encrypted package, including the manifest, with valid per-block GCM and signature | Accept under optional, firmware-required or all-block-required policy |
| V19 | Selected image blocks encrypted and others plaintext; repeat with plaintext and encrypted manifest | Accept under optional policy; same final plaintext digest and signing authorization |
| V20 | Only the manifest encrypted; all image chunks plaintext | Accept under optional policy; encrypted metadata alone provides no image confidentiality |
| V21 | Plaintext blocks arrive before the first encrypted block, then mixed remaining blocks with one master-key ID | Accept under optional policy; plaintext zero key IDs do not establish or change the master-key selection |
| V22 | 257 bytes at an allowed application base plus 12 bytes in the allowed remote test-data region: L = 269, N = 3, four SUF2 blocks | Accept; short non-final chunk ends the first region; no gap filling |
| V23 | Two one-byte regions separated by a span greater than the local included-byte limit | Accept within address/count/map policy; size and allocation depend on included bytes/chunks, not the address span |
| V24 | Adjacent source records form one region, including a 64 KiB HEX linear-address crossing | Accept after canonical merging/chunking; source-record boundaries are not image-region boundaries |
| V25 | Multiple short regions, shuffled delivery and manifest last | Accept; no global requirement that non-final chunks have U = 256 |
| V26 | Final one-byte region at `0xFFFFFFFF`, with that byte explicitly added to local address policy | Accept with a wider exclusive end of `0x100000000`; no address truncation |
| V28 | Image chunk with U = 432 and payload size 476, repeated in plaintext and encrypted transport with C = 432 | Accept with no data-area padding; manifest length is determined independently by R |
| V29 | Adjacent chunks of 1, 257 and 432 bytes in one region, with C = 432, payload sizes 48, 304 and 476, and shuffled delivery | Accept with N = 3 and L = 690; mixed lengths and adjacent short chunks are valid |
| V30 | Signing and master-key IDs both 1, then both 0xFFFFFFFF, with each mapped to its correct provisioned key | Accept; unsigned boundary values and separate key namespaces are valid |
| V32 | Empty product name and a full 12-character printable ASCII name, each explicitly accepted by protected name policy | Accept; empty is 12 zero bytes and the full-width name has no null terminator |
| V33 | One-to-four regions under one bootloader with M_max = 280 bytes and no additional count restriction, repeated with plaintext/encrypted single-fragment manifests | Accept within the same manifest-byte limit; M = 160/200/240/280 and canonical declarations 204/244/284/324 |
| V34 | Valid timestamp zero, 0xFFFFFFFF and 0x100000000; empty and 15-character terminated creator names | Accept with otherwise valid authorization; metadata does not provide freshness or user identity |
| V35 | Re-chunk identical signed regions using different N and valid transport fields | Accept with the same signed manifest after exact coverage; boot needs no transport chunk boundaries |
| V36 | Fixture CSPRNG yields an all-zero salt for an encrypted run with provisioned master-key ID 1, interleaved with plaintext zero placeholders | Accept; nonzero encrypted ID selects K1, zero salt is not an unset marker, and plaintext cannot change selection |
| V37 | Encrypted image block arrives before the encrypted manifest under incremental processing | Derive K_pkg from that block's clear salt and verify its tag before provisional storage; manifest arrival is not required for decryption |
| V40 | Change a correctly signed package from four regions to fewer maximal regions within protected address policy; repeat under M_max = 200 bytes with one/two regions and no additional count restriction | Accept within unchanged byte capacity and local policy; no implicit filling or discarded bytes |
| V41 | Valid signed security_version 0, 1 and 0xFFFFFFFF, then an older/lower value, with no separately configured rollback policy | Accept; encode/retain exact u32 and verify signature; the field alone does not enforce freshness |
| V42 | Mixed plaintext/encrypted blocks, manifest last, buffered/deferred processing, duplicates and local reset; repeat signed-only | Exactly one HKDF derivation per session processing encrypted content, none for signed-only; exact ID/salt checks precede cache use, plaintext leaves it unchanged and a new session derives anew |
| V43 | Independently sign for F1 and F2, each matching its protected target and every outer header; repeat each signed manifest across encryption modes and shuffled delivery | Accept only on its configured family; signing authorization and retained familyID stay unchanged across encryption choices and boot checks |
| V44 | Authenticated readback supported: repeat processed plaintext/encrypted image and manifest fragments with canonical declarations and alignment padding during collection; repeat with platform-encrypted storage | Accept qualifying duplicates without fingerprints; repeat GCM and compare exact original context/slice; never rewrite or advance completeness |
| V45 | Combine originals/fingerprints for unprocessed blocks with qualifying readback during collection; repeat input after collection closes | No forced early processing; closed input is ignored without comparison; duplicate-only evidence may be released, but retained-work evidence remains |
| V46 | Mixed image/manifest-fragment useful lengths 1, 12, 256, 257 and 432 with canonical declarations; configure C/C_manifest to permit the selected lengths, M_max = 440 bytes and adequate local limits | Accept; exact zero alignment/tail padding and unchanged physical block size |
| V47 | Trace incoming handling in Collected, Verifying and Committed; repeat identical, different and malformed blocks after duplicate-proof cleanup and permitted package-key cleanup | Ignore all without incoming-triggered GCM/HKDF/readback or state changes; local retained work continues, and cleanup cannot erase data still needed by it |
| V48 | Raise trusted limits for 5, 7, 8 and 40 maximal one-byte regions; use single-fragment and fragmented manifests as their lengths permit | Accept without a format four-region cap; preserve every region and verify exact manifest/image coverage, signature and every digest |
| V49 | Interleave types across global indices, including an image at zero and a manifest offset-zero fragment at a nonzero index; reverse/shuffle arrival | Accept; flags select type, offsets assemble the manifest and actual global indices select unique nonces |
| V50 | Fragment across magic, R, region-entry and signature boundaries, including one-byte fragments and manifest offsets unordered by global index; repeat with mixed encryption | Accept under optional policy and declared limits; authenticate encrypted slices before use, validate R only when its bytes are available, and verify signature only after complete assembly |
| V51 | M_max = 440 bytes: accept R = 4 under a local exact R_expected = 4 policy; then accept R = 1, 2 and 4 under an allowed-count policy, and R = 1 ... 8 with no additional count restriction | Accept only as configured; count acceptance is independent of byte capacity, with no extra manifest field or prescribed comparison rule |
| V52 | Single-region 300-byte image with C = 256 and C_manifest = 80, delivered as image `0x08000000` (256 bytes) at index 0, manifest offset 80 (80 bytes) at index 1, image `0x08000100` (44 bytes) at index 2 and manifest offset 0 (80 bytes) at index 3; repeat in every arrival order and with encryption | Accept; payload sizes 300, 124, 88 and 124; manifest coverage 0 ... 159 is exact; image addresses increase in `blockNo` order; nonces use global indices 0 ... 3 |
| V53 | Producer and verifier with a message-hashing ECDSA API and with a prehashed API, using the same manifest | Both signatures cover SHA-256 of the same 77 + 40 x R-byte message, hashed once; a signature over only the region digests, or over a double hash, is rejected |
| V54 | Image blocks whose `blockNo` order does not match increasing address order (for example, blocks 0 and 2 swapped), manifest blocks interleaved | Reject; the receiver orders image blocks by `blockNo` and does not re-sort by address to repair the package |

V27 is retired: larger padded payload declarations are no longer valid; V46 and T78 cover canonical sizing. V31 remains retired for encrypted key ID zero. V38/V39 remain retired from the single-block revision; V49/V50 cover the newly defined fragmented layout without reusing IDs. V36 retains all-zero-salt acceptance with a nonzero key ID.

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
| S28 | R zero, outside the encoding bound, or permitted M inconsistent with R, such as M = 160 with R = 4 | Struct before calculating variable entry/signature offsets |
| S29 | Signed region entries overlap, are out of order, are adjacent, or have overflowing end addresses | Struct before reads or authorization |
| S30 | Creator has no terminator, control/non-ASCII characters or nonzero bytes after its first null | Struct, even though the field is informational |
| S31 | Mutate timestamp, creator, security_version or any region start/length/digest while retaining a valid original signature and otherwise valid structure | Sig |
| S32 | Plaintext block with nonzero package salt | Format; no key derivation or encrypted-session selection |
| S33 | Change signed manifest familyID F1 to F2 without re-signing; relabel all outer headers F2 and configure protected target F2 with the same accepted product, key and ranges; use signed-only transport | Sig; matching target/header labels cannot make the old signature authorize a different family |
| S34 | Correctly signed R = 3 manifest within M_max = 440 bytes under a local exact R_expected = 4 policy | Policy; sufficient storage and a valid signature cannot override the configured count rule |
| S35 | Valid signature and region digests, but the manifest is interpreted under a different format release with the same outer magic and flags and no distinct signature domain or authenticated format identifier | Fails the compatibility requirement; a signature is accepted only under the domain or identifier of the interpretation that was signed |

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
| I7 | Master-key holder creates valid chunks for an unauthorized plaintext under a legitimately signed manifest | Reject before commit despite valid tags | Plain |
| I8 | Correctly received chunks, but corrupt candidate flash before final verification | Reject before commit | Plain |
| I9 | Move a chunk to another locally allowed address while retaining the original signed region table | Reject before commit even in plaintext transport; exact coverage cannot be replaced by equal total length | Struct / Policy / Plain |
| I11 | Correct input and candidate data, but corrupt a required reception/candidate-storage map so it no longer identifies the signed ranges or correct plaintext | Reject before unsafe reads or through coverage/digest failure | Struct / Policy / Plain |
| I12 | Replace one region digest with a hash of concatenated regions or the earlier mapped-descriptor stream, then sign correctly | Reject before commit | Plain |

I4 (stored-digest check preceding master-key selection) is retired. I10 is retired: raw per-region plaintext SHA-256 is now required; I12 tests incorrect constructions. There is no stored-image digest. I3 remains among block-bounds cases below.

## 4. Transport and receiver

| ID | Case | Expected |
| --- | --- | --- |
| T1 | Different original block for an already received index, including same plaintext with different typed flags or salt/tag | Reject association or conflicting-duplicate failure during collection |
| T3 / T17 | Conflicting count before / after the manifest arrives | Reject session conflict; transport count is not signed but all global indices and signed region bytes must be covered |
| T4 | Swap chunk content between indices, retaining otherwise valid fields | GCM Reject if encrypted; Plain Reject if signed-only |
| T5a / T5b | Clear `not main flash` / extra outer flags | Reject Format |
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
| T16 | Identical then different block in each of Collected, Verifying and Committed | Ignore both without authentication/readback; retained work and candidate unchanged |
| I3 | `blockNo = numBlocks` | Reject before writes |
| T18b | `numBlocks = 34` | Reject before writes |
| T18c | `blockNo >= numBlocks` | Reject before writes |
| T18d / T18e | `numBlocks = 0` / `0xFFFFFFFF` | Reject before writes |
| T19 | New/malformed blocks during final verification or commit | Ignore without changing candidate or interrupting local work |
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
| T30 | Unique received image count/length exceeds local image limit, or role-specific offset/U exceeds storage bounds | Reject before offending write; do not infer image count from total blocks minus one |
| T31 | Manifest received late; inspect installed retained-manifest storage before candidate authorization | Installed manifest unchanged; received manifest remains provisional |
| T32b | Change master-key ID between encrypted blocks mid-session | Reject association conflict |
| T34b | Any image U zero or above 432, including 433, 436 and 0xFFFFFFFF | Reject before writes; validate U before payload-size arithmetic |
| T35 | Individual U values pass transport checks but their sum disagrees with the late signed region-length sum | Reject before commit; earlier provisional writes remain ineligible |
| T36 | `numBlocks = 1` | Reject before writes; package requires manifest and nonempty image |
| T37a / T37b | Nonzero alignment/tail padding in manifest fragments / image blocks with U < 432 and canonical declarations | Reject Format before content processing, including nonzero bytes outside the declaration |
| T38 | Buffer all blocks while withholding chunk processing | Collected, not Committed; receipt alone cannot authorize the image |
| T39 | Malformed incoming block after collection closes, followed separately by retained-input, crypto or storage failure | Ignore incoming block without checks/readback; report the local failure and enter Failed before commit |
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
| T54 | Sum of unique image U values differs from signed region-length sum, or overflows/exceeds local limits | Reject; duplicates and manifest fragments never increase the image sum |
| T55 | Chunk range ending above `0xFFFFFFFF` or F + N overflowing u32 | Reject before unsafe buffering/writes; use wider arithmetic |
| T56 | Standard UF2 first magic `0x0A324655` with expected target MCU family ID and otherwise valid current fields, including image-first delivery | Ignore without session change or candidate writes; no fallback to earlier framing |
| T57 | Format-valid image chunk with U = 257 under a protected local image-chunk capacity C = 256 | Report Policy rejection before decryption or plaintext storage; no oversized slot write |
| T58 | Mix signed-only indices, or master-key-holder-created matching-salt encrypted indices with valid tags, whose region content/coverage differs from the chosen signed manifest | Reject by exact coverage or region digests if no earlier conflict is observable; deliberate salt reuse by a key holder cannot authorize an image |
| T59 | SUF2-magic blocks for another MCU family, including during collection | Ignore without session change or candidate writes; family filtering is not product authorization |
| T60 | Encrypted manifest or image selects master-key ID zero, even when a faulty fixture mapping offers a key under zero | Reject Format before lookup, derivation, plaintext release or writes; no default-key or plaintext fallback |
| T62 | Missing bytes within one signed region and equal-count extra bytes in a gap or another range; total L still matches | Reject exact-coverage failure, even if old candidate bytes would give matching region digests |
| T63 | Well-formed two/four-region manifest under protected M_max = 160/200 bytes respectively; repeat with tiny fragments | Reject ranges or derived M above M_max before unsafe use; input never raises protected limits |
| T64 | A correctly signed region changes its start or exceeds a configured section length constraint while remaining within generic address bounds | Reject protected region policy; a permitted count and valid signature do not override section constraints |
| T65 | First encrypted block establishes key ID 1 and an all-zero salt; plaintext placeholders intervene; a subsequent encrypted block has the same ID but another salt and a valid tag under its own key | Reject salt association before cache use; no second derivation/rekeying, and plaintext cannot reset the selection |
| T68 | Manifest and image numbering restart separately and both claim the same global index | Reject conflicting original blocks; producers must reject index reuse before encryption; no per-type nonce namespace |
| T70 | Single-fragment fixture at zero, images 1 and N arriving first; receiver supports its optimized N-slot mapping | Accept with bounded first/last slots; that fixture mapping is not inferred for fragmented/interleaved layouts |
| T71 | Repeat an accepted encrypted block's index/tag but change ciphertext, without producing a valid new tag | Reject by original-byte/fingerprint conflict or duplicate GCM verification; never treat matching tag as an identical duplicate or rewrite flash |
| T73 | First HKDF derivation fails, or cached selection is unavailable/corrupt when needed | Report cryptographic/state failure; no plaintext release, fallback key, successful output or silent rederivation |
| T74 | Relabel every signed-only outer header F1 to F2 but keep the valid F1-signed manifest unchanged; configure target F2 with the same product, key and ranges; test manifest-first/last and buffered/incremental processing | Reject signed-family policy mismatch before authorization, despite a valid signature and matching outer labels; prior provisional writes remain ineligible |
| T75 | Authenticated readback selected during collection: a master-key holder crafts different ciphertext with the same valid tag, key, nonce and AAD as an already-processed block, but different plaintext | Reject conflicting duplicate by plaintext readback despite successful GCM and equal tags; no candidate rewrite or completeness change |
| T76 | During collection, overwrite/reuse readback comparison storage, change its plaintext view or lose required key/context | Preserve originals/fingerprints first or refuse reuse; report missing/failed evidence, never duplicate success; closure removes only duplicate-specific obligations |
| T77 | Authenticated readback selected during collection: reauthenticate a repeated image index with another permitted address holding equal bytes, or a different valid U carrying an equal plaintext prefix | Reject original descriptor/context mismatch; never choose the comparison destination or length from the repeated header |
| T78 | During collection or retained processing, use any declaration other than the canonical minimum, including a larger aligned zero-padded declaration with an otherwise valid GCM tag | Reject Format before content use; no alternative valid declaration exists for fixed U |
| T79 | Manifest fragment U zero, above 432, or above the declared local C_manifest | Reject before buffering/decryption/plaintext storage; partial valid lengths are not complete-manifest lengths |
| T80 | Manifest offset plus U exceeds M_max or its last byte exceeds u32 | Reject before retention/decryption; no wraparound or offset-selected flash write |
| T81 | Distinct global indices cover overlapping manifest bytes, including equal content and valid tags | Reject observable overlap before accepting the conflicting fragment; equal bytes do not make a new index a duplicate |
| T82 | All global indices received but manifest coverage has a gap or extends beyond M derived from R | Reject before signature authorization; withheld global indices instead remain Incomplete |
| T83 | Complete global receipt contains only images or only manifest fragments | Reject missing required type/image coverage; no authorization from transport completeness alone |
| T84 | Tiny fragments supply R above the encoding bound, imply M above M_max, or imply M inconsistent with retained coverage | Reject before table/signature offset use or data-driven resource expansion; checked arithmetic and protected bounds remain fixed |
| T85 | Session fails after deriving K_pkg (for example, a buffered encrypted block fails GCM); send further blocks, then reset | Further blocks are dropped and reported. K_pkg may be erased on failure; if retained, it is not reused. Keep Failed state, the derivation marker and bound selection until reset so processing cannot resume or derive again; reset discards session state |

T5c, T61, T66, T67 and T69 are retired: offsets, partial manifest content and type-independent positions now have defined valid meanings. V49/V50 and T79–T84 cover that layout. T72 is retired because alternative valid payload declarations no longer exist; T78 covers their rejection.

T2 and T15 are retired: there is no package identifier for early update discrimination or manifest-ID reconciliation. T58 covers late detection of mixed updates; T23 retains conflicting-manifest rejection.

T34a and T42-T44 are retired: sparse images do not require full non-final chunks or a common-base formula. T52 is retired: V29 covers mixed adjacent lengths. T33a remains retired: fragment length differs from complete M; T79–T84 and S28 cover bounds/assembly. T49-T51 and T53-T55 cover image order, coverage, sums and ranges.

T6b (previous unused UF2 tail) remains retired; T37 covers the variable padding after useful content explicitly. T18a remains retired; T36 covers the revised minimum count explicitly. T32a is retired because changing encryption mode between different block numbers is now permitted under optional policy. T33b remains retired: encrypted manifests carry a salt and tag, with an implicit nonce; T47 covers malformed plaintext manifests.

## 5. Encryption

Every case rejects; no failed encrypted block's plaintext reaches candidate storage or manifest parsing. Earlier provisional chunks may have been written. Re-sign changed manifests so signature checks pass; retain old tags for AAD-mutation cases. Valid image tags do not bind a unique manifest; E4 can reach final region-digest rejection after successful decryption.

| ID | Case | Stage |
| --- | --- | --- |
| E1 | Change chunk tag | GCM |
| E3 | Flip ciphertext, keeping original tag | GCM |
| E4 | Change a signed region digest and re-sign a plaintext manifest, retaining image ciphertext/tags; for an encrypted-manifest variant rebuild all encrypted blocks with a fresh salt | Plain; valid image tags do not bind the signed manifest |
| E5 | Unknown master-key ID | MasterKey |
| E6 | Signed-only package under firmware-required or all-block-required policy | Policy |
| E7 | Relabel image ciphertext as plaintext (flags 8), zero transport master-key ID/salt/tag, retain original plaintext manifest/signature; optional-encryption policy | Plain; provisional ciphertext writes cannot authorize firmware |
| E8 | Observe failed encrypted path | GCM; no signed-only fallback |
| E9a | Omit `SUF2-PACKAGE-BLOCK-AEAD` prefix from AAD | GCM |
| E9b | Use manifest bytes instead of the specified transport-field/index/length AAD | GCM |
| E10 | Derive K_pkg from K2 while carrying K1's ID | GCM |
| E11 | Move valid ciphertext, salt and tag to another chunk index | GCM; both implicit nonce and AAD bind the index |
| E12 | Change signed length and transport final U consistently, retain original tags | GCM |
| E13 | Crypto library emits plaintext before rejecting the tag | GCM; output never reaches storage or diagnostics |
| E14 | Change transport flags, master-key ID or count without recomputing tag, with otherwise bounded consistent headers | GCM or earlier format/policy/key/bounds rejection |
| E15 | Send plaintext image chunks before manifest under firmware-required or all-block-required policy | Policy; reject before writes |
| E16 | Buffer-first strategy only: receive a complete encrypted package containing one bad tag; repeat with bad manifest tag | Collected does not imply authenticated; processing rejects before releasing the failed block's plaintext, parsing a failed manifest or committing |
| E17 | Encrypted package sent to a device whose policy accepts only signed-only packages (no master key provisioned) | Policy or MasterKey; no plaintext candidate writes |
| E18 | Shift image target addresses within allowed ranges, retain original tags and send an image block before the manifest | GCM; target address is bound by AAD, no failed chunk plaintext released |
| E19 | Corrupt encrypted manifest ciphertext, salt or tag | GCM or earlier salt association, before manifest parsing or signature verification |
| E20 | Any plaintext manifest fragment under all-block-required policy, with every image encrypted and other manifest fragments encrypted | Policy before using the offending fragment; one encrypted fragment does not satisfy all-block policy |
| E21 | Only some image chunks encrypted under firmware-required policy; repeat with encrypted manifest | Policy before any offending plaintext image write; one encrypted block does not satisfy whole-image policy |
| E22 | Use old chunk AAD, or encrypt using an image ordinal, local slot or per-type fragment number instead of the actual global index | GCM when the substituted index differs; the exact domain, typed flags and global index are required |
| E23 | Move encrypted manifest content to an image index or vice versa, retaining salt/tag and otherwise bounded typed fields | GCM; implicit global nonce, typed flags and address/offset bind the role |
| E25 | Fully encrypted package with valid GCM tags, but an invalid manifest signature | Sig before authorization; GCM does not replace signing |
| E26 | Use earlier `SUF2-BLOCK-AEAD`, `SUF2-MAPPED-BLOCK-AEAD` or `SUF2-REGION-BLOCK-AEAD` domain with otherwise correct current headers and plaintext | GCM |
| E27 | Change an encrypted image block's outer family F1 to F2 without recomputing its tag; deliver it before the manifest on protected target F2 so filtering passes | GCM; outer family remains bound by AAD independently of the later signed-family check |
| E29 | Change the salt with original ciphertext/tag retained; repeat by changing the salt consistently in every encrypted block | GCM or earlier association failure; KDF and AAD use the actual salt |
| E30 | Use K_master directly for GCM, wrong HKDF hash/info/output length, or skip Extract with otherwise valid headers | GCM; exact derived-key construction is required |
| E31 | Encrypt image block 1 with a big-endian block-number nonce or with nonzero trailing nonce bytes | GCM; nonce layout is little-endian u32 followed by eight zeros |
| E32 | Copy ciphertext/tag from another fresh-salt package, relabel its salt to the current session's salt, preserving otherwise matching transport fields | GCM; early salt matching cannot make foreign ciphertext valid |
| E33 | Flip the encrypted manifest/image type bit while retaining ciphertext/tag and global index | GCM or earlier role-range/policy rejection; the type is authenticated, not inferred from index |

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
| B17 | Trace fragmented/interleaved image and manifest writes under direct and staging policies, including image index zero | Direct image writes use validated addresses; slots use a validated local map; manifest offsets select only bounded provisional manifest storage, never flash destinations |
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
| B37 | Discard reception chunk descriptors after verified installation; boot each valid R = 1 ... 4 manifest under one M_max = 280-byte fixture with no additional count restriction | Valid boot using only the signed region table within fixed capacity; inconsistent M/R or missing entries fail boot |
| B38 | Correctly signed retained manifest exceeds M_max, has inconsistent M/R or violates configured count/section constraints; include R = 3 within M_max = 440 bytes when current local policy requires R_expected = 4 | No boot; the protected capacity/policy does not change to match retained metadata |
| B39 | Valid retained signed manifest for F1 presented at boot on protected target F2, with the same accepted product, signing key, bytes and ranges | No boot without transport headers; the signed familyID must match protected boot configuration |
| B40 | Platform storage encryption supported: store the image and retained manifest encrypted, repeat with either one encrypted alone, across supported transit modes | Same signed fields and plaintext region digests; valid commit and boot through the exact decrypted manifest and installed execution view, without SUF2 transit keys at boot |
| B41 | Platform storage encryption supported: supply stored image ciphertext rather than the decrypted execution view to hashing; then change an included decrypted byte or switch execution to a different decryption view after verification | No boot; ciphertext hashing cannot satisfy plaintext verification, modified plaintext fails its signed digest, and execution cannot use an unchecked view |
| B42 | Platform storage encryption supported: fail a manifest/image decryption read or make required platform decryption state unavailable; interrupt persistence of that state before commit | Report failure; no authorization or boot without recoverable plaintext views; incomplete persistence cannot establish boot eligibility |
| B43 | Stream partial writes into sectors containing prior bytes, including values that require 0-to-1 flash transitions | Preserve every byte outside the update and all earlier staged bytes through read-modify-erase-program |
| B44 | Install a signed region that ends partway through an erase sector containing excluded bytes | Preserve all excluded bytes in the sector, or reject before destructive writes |
| B45 | Candidate's later region exceeds the application slot after an earlier region fits | Reject during full-map preflight before invalidating metadata or changing application bytes |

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
| PR9 | Duplicate signing-key IDs or duplicate master-key IDs assigned to different keys in one device configuration | Reject ambiguous provisioning within that namespace; no default or first-match selection |
| PR10 | Producer/provisioning inputs use negative key IDs, values above 0xFFFFFFFF or zero for signing/encrypted master-key selections or assignments | Report invalid input; no truncation, wraparound, default-key selection or unsigned/plaintext fallback |
| PR11 | Product text longer than 12 characters or creator text longer than 15, or either containing null/control/non-ASCII characters | Report invalid input; preserve case/spaces without truncation or replacement; full 12-byte product name and empty names are valid |
| PR13 | Creator/timestamp values changed, including empty/zero and timestamp above 32-bit range | Encode exactly and sign new metadata; no identity, freshness or rollback authorization inferred |
| PR14 | Fixture CSPRNG supplies fresh 16-byte salts across two independent producers, then fails; user attempts salt/nonce overrides | One salt per encrypted run repeated in its encrypted blocks; report RNG failure without a fallback salt or successful output; overrides refused |
| PR15 | Independent HKDF-SHA-256 vectors with known test master/salt, exact info and L = 32 | Extract/Expand output agrees across producers and receiver; no direct use of K_master for GCM |
| PR16 | Nonce indices 0, 1, 0x01020304 and 0xFFFFFFFE; attempt negative/overflow indices or a second encryption of one index | Exact 12-byte little-endian-index/zero-tail nonces; reject invalid inputs or repeated encryption without wrapping |
| PR17 | Fail encryption partway through; change content, signature, key label, coverage or chunking; separately copy/retransmit completed output | Discard failed/changed encryption context and regenerate every encrypted block with a fresh salt; exact copies retain original ciphertext without re-encryption |
| PR18 | Two producers independently encrypt packages under the same master key, with distinct fixture-generated salts and no shared ledger | Distinct K_pkg values; the same block numbers can recur across packages without key/nonce reuse; no global block-invocation counter required |
| PR20 | security_version 0, 1 and 0xFFFFFFFF; attempt negative/overflow values or change a valid signed value | Encode exact u32 at header offset 48; report invalid input without wrap/truncation; changed value requires new signing and fresh encrypted output, not timestamp inference |
| PR21 | Build for F1/F2; attempt negative/overflow family IDs or repackage one signed manifest for another family | Encode familyID as u32 at signed-header offset 52 and in every outer header without truncation/wrap; changing family requires new signing and fresh encrypted output |
| PR22 | Regions exceed the format encoding bound or target's documented limits | Report unsupported input without gap filling, merging nonadjacent regions or discarding bytes |
| PR23 | Five/eight/forty regions within declared target limits, with fragmented manifests and image index zero | Preserve every region; emit exact manifest/image coverage, canonical declarations and global unique indices; sign once over complete header/table |
| PR24 | Reuse an index between types, leave global numbering gaps or overflow F + N | Report invalid numbering/count before encryption; never restart nonce numbering by type |
| PR25 | Re-fragment an unchanged signed manifest across header/table/signature boundaries | Signing bytes remain unchanged; rebuild transport context and fresh-salt encrypted blocks, using each fragment's actual index/offset/U |

PR1 and PR2 are retired: random transmitted nonces and the direct-key shared invocation ledger no longer apply. PR14–PR18 cover the derived-key replacement.
PR12/PR19 remain retired from the former capped/single-block layout; PR22–PR25 cover the revised producer requirements.

## 8. Robustness activities

- Fuzz block/manifest parsing and sessions under fixed limits; no crash, unchecked writes, unauthorized commit or unbounded state.
- Exercise filesystem partial writes, rewrites and unrelated sectors; only complete validated sectors enter block processing.
- Exercise real flash alignment and interruption under each declared storage policy.

## 9. Vector plan

Publish test-only vectors for every permitted region count under the fixture cap and each encryption mode. Include complete transport bytes and decoded fields, exact manifest and image plaintext, all signed field values and region digests, signed-message hash and low-S signature, and the test-only key material and intermediate derivation, nonce, AAD, ciphertext and tag values defined by [section 7](suf2-specification.md#7-cryptographic-construction). Derive layout and lengths from the specification rather than a second schema here.

Include fragmented manifests, split fields/signatures, arbitrary type positions, image index zero, missing/overlapping/out-of-range fragments, declared resource limits, canonical declarations, encrypted zero-ID rejection, one cached derivation, same-tag conflicts and closed-input ignore. Re-fragmentation/re-chunking may preserve signing but requires fresh encrypted output. Run each package under supported processing strategies; write timing is strategy-specific.

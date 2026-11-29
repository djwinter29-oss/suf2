# SUF2 security design

SUF2 separates three decisions: whether a transport block is well formed, whether its image was authorized by a trusted signing key, and whether the platform can safely run that image. Passing the first check does not imply either of the others.

The tables below map the [threat model](../reference/threat-model.md) to the [specification](../spec/suf2-specification.md). They describe design intent, not demonstrated protection. Platform assumptions are in [trust-chain.md](../reference/trust-chain.md), practical receiver choices in [design-guidelines.md](../implementers/design-guidelines.md), and planned checks in [conformance.md](../spec/conformance.md).

The region-table draft permits one to four sparse regions, variable image chunks up to
432 bytes, unsigned 32-bit key IDs, encrypted manifests and mixed plaintext/ciphertext blocks.
Encrypted blocks repeat a 16-byte salt in the 44-byte header, derive a package
key with HKDF-SHA-256 and construct their nonce from global blockNo. Flags
8/9 identify images and 10/11 manifests, rejecting earlier untyped drafts
before writes without enlarging the header.
Its signature binds region addresses, lengths and raw plaintext digests.
The 160-to-280-byte manifest contains signed familyID/security_version and the complete boot region table. Manifest zero and images 1 ... N must match their explicit types. No current packer
or receiver implements this revision. The dashboard experimentally emits an
earlier contiguous per-block encryption contract. See [prototype support](../spec/suf2-specification.md#13-open-items).

## Host packer boundary

The [host prototypes](../../host/README.md) provide Python and .NET CLIs and a
static browser dashboard. All three require signing. CLI packers remain
signing-only; the dashboard offers experimental firmware-only or all-block
encryption, incompatible with current firmware. It generates random nonces and
rejects repeats within a package, but has no shared AES-key lifetime accounting
or cross-package nonce history for that older direct-key construction.
It has not implemented this draft's dedicated master keys, fresh salts or HKDF.
Removing the old ledger requirement here does not fix the prototype's random-IV
limitations or establish encrypted-producer conformance.
Host tests do not establish receiver or platform assurance.

All current packers still normalize to a contiguous image. Explicit HEX gap
filling in the dashboard adds actual included bytes; it does not implement the
region-table draft or remove its existing contiguous-image limits.

The dashboard reads selected firmware and private keys locally and downloads
the package. It sends neither to a server and does not retain keys in browser
storage. Its default demo mode bundles the intentionally public development
signing key; anyone can sign with it, so it provides no product authorization.
The default encryption key is also public and provides no confidentiality.
Users can instead supply their own signing and AES keys. That does not make browser signing
inherently trusted: the deployed page, browser and extensions are part of the
signing boundary. A compromised
page could steal a selected key or sign different firmware. Production signing
belongs in a protected offline pipeline or hardware signer.

The repository includes intentionally published test signing and AES keys in
[`secret/`](../../secret/README.md) for development builds. They are public
credentials and provide no security; products must provision their own keys.
Other generated private test keys remain local. Certificates are containers,
not a new trust model: the draft selects a provisioned P-256 key by its
assigned unsigned 32-bit identifier. Signing and AES IDs are separate protected
namespaces; duplicate or unknown IDs are rejected without default-key fallback.
Zero is invalid for both signing and encrypted master-key selections.
Transport flags select encryption; plaintext blocks carry an unused
zero key placeholder without looking up a key.
These selectors do not reduce P-256 or AES-256 key strength. Current prototypes
still use point-derived 16-byte signing IDs and opaque 16-byte AES IDs.

## What SUF2 v0.1 covers

SUF2 is a firmware package format and bootloader verification profile. Version 0.1:

- **Mandatory authentication:** the ECDSA P-256 signature authorizes product identity, target familyID and every region start, length and SHA-256 digest. Exact received coverage and all stored region digests must pass before the image becomes bootable.
- **Sparse region images:** one to four maximal address regions are permitted as one authorized image. Gaps are not transferred, filled or hashed. Protected local policy still checks every range and whether special-region writes or excluded executable bytes are safe.
- **Optional transit encryption:** each selected block, including the manifest, uses AES-256-GCM with an HKDF-derived package key and an implicit block-number nonce. Its clear salt permits independent decryption before manifest arrival. Tags precede plaintext release or decrypted-manifest parsing. Installed firmware and the retained manifest are plaintext. Producers can encrypt none, firmware only, all blocks or a selected mixture; protected receiver policy independently determines acceptance.
- **UF2-derived transport:** packages use UF2's 512-byte layout with the custom first magic `SUF2`, not standard UF2 framing. An integration may deliver those blocks over USB mass storage, serial, network or radio; the delivery protocol itself is not specified. Format recognition is not authentication.
- **Per-boot verification:** the bootloader keeps the signed region manifest and re-verifies every included installed region on every boot; no reception chunk map is required at final addresses.
- **Signed security-version input:** a u32 security_version is retained for separately defined platform rollback policy. Its presence does not provide protected counter state, advancement or enforcement.
- **Root of trust from the platform:** SUF2 does not protect the bootloader or trust anchor itself; the platform must satisfy the generic requirements in [trust-chain.md](../reference/trust-chain.md).

Not in v0.1: anti-rollback enforcement or protected counter management, key revocation and rotation, encryption at rest, independently versioned components or multi-package transactions, runtime isolation of the application, provisioning of the trust anchor, and authenticated bootloader updates. Multiple address regions share one manifest and commit decision.

## Sparse-image boundary

Each region digest is raw SHA-256 of its plaintext. The manifest signature binds
that digest to its start and length, so moving identical bytes requires new
signing authorization. Transport headers are not individually signed.
Exact received region coverage and every stored region digest must pass before
authorization; matching total lengths or hashes over pre-existing bytes cannot
replace missing reception. A valid AES-GCM tag alone remains provisional.

Transport chunk boundaries are not signed. Valid re-splitting of identical
regions may preserve the signed manifest, but a new encryption run needs a
fresh package salt and re-encryption of every encrypted block.
The 256-byte recommendation is not a security bound: receivers must validate
the format's 432-byte maximum, declared payload coverage and any protected local
chunk capacity before using bounded storage or decryption buffers.

The first magic identifies SUF2, while the outer family ID filters the target
MCU. The same familyID is signed in the manifest, must equal every collected
block and protected target configuration before authorization, and is rechecked
against the protected target at boot. This prevents signed-only cross-family
relabeling even when keys, products and address policies are shared; modifying
the signed field to match a new target invalidates the old signature. Encryption
choices cannot change this authorization. Signed product policy remains required.
No package identifier binds
blocks to one unique signed manifest. A session collects one update; different
salts or master-key IDs reject mixed encrypted runs early. Salt matching is not
authorization: signed-only mixing and deliberately matching-salt content can
still pass early checks.
Conflicting duplicates fail early; otherwise exact coverage and signed region
digests must reject unauthorized ranges or substituted bytes before commit or boot.
Conflict detection covers all 512 original bytes. GCM tags alone are unsuitable:
altered ciphertext can retain a tag, payloadSize is not authenticated, and a
master-key holder can construct different valid ciphertext with the same tag.
Retained originals or full-block SHA-256 fingerprints preserve this rule.
This permits later failure after provisional writes, including destructive
recovery, rather than guaranteeing early detection of every mixed transfer.

The master key is dedicated HKDF input, not a directly used AES-GCM key.
Each encryption run uses a fresh 128-bit CSPRNG salt and encrypts each selected
block number once. The old shared random-IV block-invocation ledger is not
required, but salt reuse repeats the derived key and can repeat nonces.
Random-salt collision risk grows with the number of runs under the same master
key; it is not zero or a promise of unlimited use. Changed content/headers and
failed encryption runs require a fresh salt. Exact ciphertext retransmission
does not. Derivation gives no forward secrecy: master-key extraction exposes
all its package keys, while package-key extraction alone need not expose the
master key. A receiver cannot prove salt freshness or prevent signed replay.

The first encrypted block binds a nonzero master-key ID and exact salt.
Derive K_pkg once on first encrypted processing and cache it only for the
session; later encrypted blocks must match both values before use.
Plaintext placeholders cannot reset selection or cache, and reset discards
them. Buffered collection may defer derivation. An all-zero generated salt
is valid, but key ID zero is not.

The retained signed manifest includes all boot read ranges and digests.
A bootloader preconfigures protected R_max and fixed M_max = 120 + 40 x R_max;
neither is learned from incoming metadata. Accept any 1 <= R <= R_max, with
M = 120 + 40 x R within that capacity. Validate bounded M/R consistency,
signed familyID against the protected target, table structure and protected
address policy, verify its signature,
then hash each installed region at its signed start. No separate chunk map is
needed at final addresses. Reception and slot staging may still need a local
coverage/storage map; recovery must revalidate any mapping it needs. Store the
manifest and every included region durably before eligibility.

Known board section starts and permitted/exact sizes may add protected policy
constraints. Fixed buffer capacity never replaces range, signature,
coverage or plaintext-digest validation.

The product name is a stable fixed-width 12-byte ASCII code, not a digest.
Timestamp and creator name are signed information only: neither proves
freshness or a person's identity, selects a key or changes protected policy.
Plaintext manifests disclose this metadata, so avoid unnecessary personal data.
security_version is signed, but only a separately specified platform policy
may use it after signature verification. No protected monotonic-state or
rollback-enforcement mechanism is provided by the field itself.

Sparse input is not permission to write configuration words, loader flash,
keys or security settings. Platform policy must authorize each range, preserve
excluded bytes across erase units and ensure readable included bytes remain
stable through verification. Unchecked gaps cannot become authorized executable
firmware; executable or boot-critical firmware contents outside this image need
an independently trusted platform mechanism.

## Update lifecycle in SUF2 v0.1

The generic [secure boot lifecycle](../reference/secure-boot-lifecycle.md) separates authorization, installation and boot eligibility. SUF2 requires the same outcomes under every processing strategy:

- **Receipt is provisional.** Check transport structure and local bounds before retaining input. Recheck cached blocks when processing them; a full package buffer is not an authorized image.
- **Plaintext processing is controlled.** Enforce encryption policy and block tags before releasing decrypted bytes or parsing a decrypted manifest. Keep modified destinations ineligible.
- **Authorization covers every stored region.** Verify the manifest, policy and exact reception coverage, then hash each region's actual stored plaintext. Verify all final destinations after any copy.
- **Commit is durable.** Store every verified region, the exact signed region manifest and destination association before eligibility. Verify again on every boot.

Processing and storage trade-offs are described in [design guidelines section 2](../implementers/design-guidelines.md#2-receive-verify-then-commit).

## Objectives

How SUF2 v0.1 answers the [security objectives](../reference/threat-model.md#security-objectives):

| Objective | v0.1 answer |
| --- | --- |
| O1 Authenticity | **Provided** for updates through the bootloader; for boot, only when the platform protects the loader and anchor |
| O2 Integrity | **Provided** (detection), with the platform limits on U8 and P3 below |
| O3 Applicability | **Provided:** signed product name and region starts/lengths/digests; each destination also requires protected local authorization |
| O4 Freshness | **Not provided** |
| O5 Key lifecycle | **Not provided:** several keys may be provisioned, but none can be revoked |
| O6 Confidentiality in transit | **Optional:** selected image content and manifest bytes; UF2 and transport metadata stays visible |
| O7 Confidentiality at rest | **Not provided** |
| O8 Safe installation | **Designed:** no incomplete/unverified candidate boots; old-image preservation depends on storage policy, with independent recovery when it can be lost |
| O9 Robustness | **Designed:** fixed layout and bounded state; needs fuzzing evidence |
| O10 Root-of-trust protection | **Platform** responsibility |
| O11 Runtime containment | **Not provided** |
| O12 Availability | **Partial:** independent trusted recovery permits replacement without relying on the application. Availability still depends on power, functioning hardware and access to recovery; update-interface access can be used to deny service |
| O13 Device-secret confidentiality | **Partial:** the loader does not export protected secrets, but key extraction and side-channel resistance depend on the platform |
| O14 Host-tool robustness | **External:** host-tool package parsing and hardening are outside the device profile |

## How each threat is treated

Treatment values:

- **Mitigated:** SUF2 requires a mechanism intended to defeat the threat.
- **Partial:** SUF2 reduces the risk or detects the attack, but cannot prevent it alone.
- **Platform:** depends on the platform guarantees in [trust-chain.md](../reference/trust-chain.md).
- **Accepted:** known and not addressed in v0.1.
- **External:** belongs to systems outside the bootloader, such as the signing pipeline or delivery service.

References are sections of [suf2-specification.md](../spec/suf2-specification.md), [design-guidelines.md](../implementers/design-guidelines.md) (DG) or the generic [trust-chain requirements](../reference/trust-chain.md#2-requirements-for-a-verified-boot-claim) (TC), and cases in [conformance.md](../spec/conformance.md).

### Update input

| ID | Treatment | How | Reference | Test |
| --- | --- | --- | --- | --- |
| U1 | Mitigated | Mandatory signature check against a provisioned key; no unsigned mode | spec 7, 9 | S1–S6, S18a–S18c, S24 |
| U2 | Mitigated | Manifest signature, signed familyID matching every collected block and protected target, exact region coverage, all stored region digests and encrypted-block GCM tags. AAD binds salt, family, typed flags/key/count, global index, image address or manifest offset and useful length, not a unique signed manifest. N is not signed; all global indices, exactly one manifest and every signed region must be covered | spec 3–7, 9 | S1, S28–S31, S33, T74, I1, I5–I9, I11–I12, E1, E3–E4, E11–E13, E18–E23, E25–E27, E29–E33, T58, T62, T66–T69 |
| U3 | Mitigated | One-update collection, address ordering, count/duplicate and encrypted salt/key checks, exact coverage and signed region digests. Matching-salt or signed-only mixed content may pass early checks but cannot authorize different region content or missing/extra ranges. Pre-manifest input remains provisional; other families are filtered | spec 4, 5, 8 | T3, T13a–T13b, T17, T23, T40, T58–T59, T62, T65 |
| U4 | Mitigated | Valid reordering and identical full-block duplicates are accepted under buffered and incremental strategies. Original-byte comparison or SHA-256 fingerprints, not GCM tags alone, detect conflicts. Conflicting duplicates/counts fail collection; missing blocks prevent authorization. Closed sessions cannot be changed by input | spec 8 | V5–V7, V16–V17, T1, T8–T10, T14, T16–T22, T38–T39, T71–T72, I2, I3 |
| U5 | Partial | Fixed layout, checked arithmetic, bounded caller-owned state. Evidence depends on fuzzing, which is not yet planned in detail | DG 1 | T4, T5a–T5c, T6a, T6c–T6d, T11a–T11b, T24–T27; fuzzing plan (gap) |
| U6 | Mitigated | Manifest type requires index/offset zero and local manifest storage, never a flash address; images require indices 1 ... N and image address policy. Staging uses S x (i - 1) with S x N bounds before manifest arrival. Signed region ranges, exact coverage and checked arithmetic govern writes. Sparse headers cannot authorize gap or protected-region writes | spec 3–6, 8; TC 2 | T5c, T11b, T45, T49–T51, T53–T55, T57, T62, T66–T70, I9, I11–I12, E18, S11a, S29, B17, B32, B34–B37 |
| U7 | Partial | Fixed limits and session reset on link disconnect bound resource use. Someone with access to the update interface can still keep the device in update mode | spec 8; DG 5 | T9, T10, T12 |
| U8 | Partial | Every candidate/final region is verified against the signed table. All included bytes and exact signed region manifest must be durable before eligibility and unchanged through commit/use and handoff; needed staging maps are separately bounded and validated | spec 9; DG 2; TC 2 (item 5) | I8, I11, B9, B27–B30, B32, B34, B37 |
| U9 | Partial | The loader does not export keys or protected plaintext; protection against extraction through physical access or side channels is not guaranteed by the package profile | DG 8; TC 2 | B10; platform review |
| U10 | Platform | Security configuration must be stored and protected as part of the platform policy; package metadata cannot change it | spec 6, 9; TC 2 | B12; platform review |
| U11 | Partial | Generic error handling must not disclose secrets; timing and side-channel behavior require cryptographic-library and platform review | DG 7, 8 | side-channel review (gap) |
| U12 | Platform | Normal update-mode requests and update-interface commands must not bypass package authorization or grant privileges | DG 5; TC 2 | B14; platform review |
| U13 | Mitigated | Parsing and provisional writes are bounded by local storage policy even before the manifest. Block tags precede encrypted plaintext writes and decrypted manifest parsing; manifest signature/image policy and final signed digest precede authorization and boot eligibility. Unauthenticated input may cause flash wear or loss of the old application under destructive recovery | spec 6, 8, 9 | S1, T5a–T5c, E1, E3–E4, E13, E19, E29–E32, I7, T28–T31 |

### Distribution and host

| ID | Treatment | How | Reference | Test |
| --- | --- | --- | --- | --- |
| H1 | Mitigated | Signature verification and signed familyID matching the protected target and every collected block, including signed-only packages; boot rechecks retained familyID | spec 3, 6, 9 | S1, S33, T74, B39, I1, V43 |
| H2 | Accepted | Signed security_version permits separately specified policy, but v0.1 defines no anti-rollback enforcement or protected counter management | spec 6.3, 12 | B8, V41 (document acceptance without enforcement), S31 |
| H3 | Mitigated | Canonical fixed-width 12-byte signed ASCII product name checked case-sensitively against protected local policy. Empty needs explicit acceptance; creator/timestamp are not authorization | spec 6, 9 | S10, S26b–S26c, S27, V32, V34, PR13 |
| H4 | External | Delivery-service availability | none | none |
| H5 | External | Host tools must treat packages as untrusted input; host-tool hardening is outside the device profile | DG 1 | host-tool tests (separate) |
| H6 | Accepted | Encryption hides only selected content. Manifest encryption hides names, timestamp, security_version, signing ID and region digests; family, block counts/lengths, chunk addresses, master-key ID, salt and traffic remain visible. Repeated salts correlate encrypted blocks. Plaintext region digests permit guess confirmation | spec 3, 6 | none |

### Signing and keys

| ID | Treatment | How | Reference | Test |
| --- | --- | --- | --- | --- |
| K1 | Accepted | Guidance on offline keys; several keys may be provisioned, but there is no revocation or rotation | DG 6; TC 6 | none |
| K2 | External | Build and signing pipeline security | none | none |
| K3 | Partial | Test keys are labelled, and production configurations must reject them | DG 6; TC 6 | B20 (planned; not yet run) |
| K4 | Accepted | A key per product or fleet segment limits the blast radius compared with one fleet-wide key, but extraction exposes packages protected by that key across its devices. Hardware resistance to key extraction is a platform concern | DG 6 | platform key-extraction review |
| K5 | Partial | Dedicated master keys use HKDF-SHA-256 with a fresh CSPRNG salt per run. Receivers bind nonzero ID/exact salt and cache one derivation per encrypted session; mismatches fail without rekeying. Global blockNo nonces never use zero-based image slots. Failed/changed runs require new salts. No overrides/shared block-invocation ledger; salt-collision/GCM limits remain and receivers cannot prove salt freshness | spec 7; DG 6 | PR14–PR19, E29–E33, T65, T68, T73, V42 (planned; not yet run) |
| K6 | Mitigated | Only provisioned keys are trusted; unsigned 32-bit IDs select protected mappings in separate signing/AES namespaces. Zero selections/assignments, unknown IDs and duplicate mappings cannot select a default key or bypass signing. Plaintext ID zero is only a placeholder | spec 6.1, 9 | S4–S6, S25, E5, V30, T60, PR9–PR10 |
| K7 | Partial | Published incompatible contracts need per-block discrimination before writes; unreleased draft revisions are not compatibility guarantees. Failed GCM never falls back to plaintext. Local policy enforces encryption independently of signed region authorization | spec 7, 9, 11 | S7a–S7d, S17, S28, E6–E8, E15, E17, T41 |
| K8 | Accepted | v0.1 has no key-revocation or retirement mechanism; a provisioned key remains trusted | spec 12 | none |
| K9 | Out of scope | v0.1 does not define authorized key transitions or recovery from a transition that removes all usable keys | spec 1, 12 | none |

### Application and bootloader

| ID | Treatment | How | Reference | Test |
| --- | --- | --- | --- | --- |
| X1 | Accepted | The update-mode request is one-shot and grants nothing | DG 5 | B6 |
| X2 | Platform | Per-boot verification detects image changes. Without hardware boot protection the application can replace the loader, key or policy. A verified-boot design that restricts application flash access is not yet defined | spec 9; TC 2 | B3, B4; platform review |
| X3 | Partial | Application-facing subcase of U12: the request only selects update mode; the platform must ensure the application-to-loader interface cannot modify protected state or grant privileges | DG 5; TC 2 | B6, B7; platform review |

### Storage and physical access

| ID | Treatment | How | Reference | Test |
| --- | --- | --- | --- | --- |
| P1 | Partial | The installed image and retained manifest are verified at every boot. Modification is detected, not prevented | spec 9; DG 4 | B3, B4, B21 |
| P2 | Platform | Requires a root of trust established by trusted provisioning, plus a trust anchor and boot policy protected against the stated attacker; the verifier may be immutable or authenticated by an earlier trusted stage | TC 2 (items 1, 2) | platform walkthrough |
| P3 | Platform | Checked code must stay unchanged until handoff (TC 2 item 5). Keeping it unchanged while it runs is a separate runtime protection the platform must provide (TC 4) | TC 2 (item 5); TC 4 | platform walkthrough |
| P4 | Accepted | Encryption is transit-only | spec 12 | none |
| P5 | Partial | Staging, inactive slots or destructive recovery are platform choices. The old image may be lost; incomplete candidates remain ineligible and independent trusted recovery is required when needed | spec 8.3; DG 3 | B1, B2, B5, B25–B27 |
| P6 | Accepted | Verification failure enters recovery; watchdogs and health checks are the integrator's job | DG 3, 5 | none |
| P7 | Accepted | Hardware attacks are outside the v0.1 profile | none | none |
| P8 | Mitigated | Reception completeness is discarded on reset. Installation recovery may reuse a complete stored candidate only after re-authenticating it and its manifest under current policy; journals never authorize firmware | spec 8.2–8.3; DG 3 | B2, B11, B29, T10, T21 |
| P9 | Platform | Debug and alternate boot paths must provide equivalent authorization and integrity guarantees under protected local policy, or be disabled against the stated attacker; a reachable bypass prevents a verified-boot claim | TC 2 (item 3); TC 3 | platform walkthrough |
| P10 | External | Correct trust-anchor and policy provisioning is outside SUF2 and must be established by the manufacturing process | TC 2; TC 6 | manufacturing/provisioning review |
| P11 | Out of scope | v0.1 defines application packages, not bootloader-update authorization or rollback policy | spec 1, 12 | none |
| P12 | Platform | Recovery interfaces must preserve equivalent authorization and protected-state guarantees under protected policy; they may use a distinct verifier or key if explicitly authorized | DG 3, 5; TC 2 (items 3, 7) | B13; platform walkthrough |
| P13 | Partial | Transfer limits bound individual sessions but do not prevent flash wear from repeated writes. Signed security_version provides no protected counter management; a platform using irreversible counters or fuses must avoid exhausting them | spec 6.3, 8, 12; DG 9 | endurance analysis (gap) |
| P14 | Accepted | v0.1 defines no anti-rollback enforcement for firmware or key-policy state; signed security_version and integrity checks alone do not establish freshness | spec 6.3, 12 | B8 covers old signed firmware; authentic policy-state rollback has no test |

## Outcomes by platform class

SUF2 does not provide a hardware root of trust, so the outcome depends on the platform. The classes are defined in [trust-chain.md](../reference/trust-chain.md#3-assurance-labels):

- **Authenticated update:** the update path accepts packages authorized by a trusted key and local policy. This does not promise per-boot image checks or equivalent guarantees across other boot paths.
- **Verified boot:** every boot path reachable to the stated attacker ends at a trusted verifier, which checks the installed image against protected local policy on each boot and ensures the checked bytes are the bytes executed.

"Holds" means the objective is intended to hold if the platform requirements are met; it is not an assurance claim for a particular device.

| Attacker | Authenticated update | Verified boot |
| --- | --- | --- |
| A. Update interface | Holds for authenticity and integrity; availability not protected | Same |
| B. File tampering | Holds | Holds |
| B. Replay of an old signed file | **Does not hold** (H2) | **Does not hold** (H2) |
| C. Compromised host | Holds | Holds |
| D. Compromised application | **Does not hold:** it can overwrite the loader, key or policy (X2); runtime containment is not provided | Loader, trust anchor and policy are protected against this attacker; persistent firmware and update-state changes are checked at boot; runtime behavior is not contained |
| PH1. Physical interruption/access | Holds for authenticity and integrity; availability may be affected | Same |
| PH2. Flash or debug access | **Does not hold** while the attacker can effectively write the loader/key or use an alternate boot path (P2, P9) | No claim against effective flash/debug access unless hardware prevents it and all alternate paths preserve verification; in that configuration, assess the attacker against the capabilities that remain. Firmware may still be readable (P4) |
| PH3. Laboratory attacker | No resistance to probing or fault injection is claimed (P7) | Same; requires separate hardware evidence |
| F. Signing compromise | **Does not hold** (K1, K2) | **Does not hold** |

## Assumptions

- The trust anchor was provisioned correctly and cannot be changed by the attacker in question.
- The signing key stays secret.
- The cryptographic library is correct.
- The bootloader is installed by a means outside SUF2.
- The package producer generates fresh salts and constructs unique block-number nonces as required (K5).
- Each master key is dedicated to this HKDF profile and never used directly for AES-GCM (K5).
- Device security configuration and provisioning are protected by the platform and manufacturing process (U10, P10).

## Claims that need evidence

| Claim | How it will be checked |
| --- | --- |
| A rejected or interrupted update never leaves a bootable partial image | Fault-injection tests (B2) |
| Candidate verification and any source re-verification preserve checked bytes through commit/use | Tests I8, B9, B27 and a hardware review of TC 2 item 5 |
| A forged or corrupted journal cannot cause an unverified boot | Test B11 |
| Device security policy cannot be changed through package or recovery input | Test B12 and platform review |
| Recovery paths do not bypass authorization or protected-state checks | Test B13 and platform walkthrough |
| Normal update-mode requests do not grant privileges beyond selecting the update path | Test B14 |
| The parser and out-of-order flash writes handle hostile input safely | A fuzzing plan (to be written) and applicable tests T1–T27 |
| Hardware boot protection gives the integrity described above | Each platform's documentation and a hardware walkthrough |
| Per-boot verification of large images is fast enough | Measurement on each target |
| Device secrets resist physical extraction and secret-dependent timing | Platform and cryptographic-library review |
| Repeated updates do not exceed the target's flash endurance assumptions | Target-specific endurance analysis |

Known gaps: executable fuzzing and producer-test harnesses (PR3, PR14–PR20, K5), platform assurance tests (including B20–B21), a side-channel review (U11), flash-endurance analysis (P13), provisioning evidence (P10), recovery-path tests (P12), and platform walkthroughs. B14 covers the normal update-mode request in U12.

## Decisions for v0.1 and future work

Fixed for v0.1:

- Signed security_version but no required anti-rollback enforcement or protected counter management (H2, P14); no key revocation or rotation (K1, K8, K9), no encryption at rest (P4).
- Encryption is optional and protects selected image and manifest content in transit only (H6).
- The root of trust, security-policy protection, runtime containment, recovery-path protection and bootloader-update policy are the platform's or integrator's job (P2, P3, P9–P12, U10, X2, X3).

Candidates for later work:

- Protected monotonic state and interruption-safe rollback enforcement using the existing signed security_version, without changing its manifest layout (H2).
- A key revocation, retirement or rotation mechanism (K1, K8), with a recoverable key-transition protocol (K9).
- A verified-boot profile in which the loader restricts application flash access on hardware that supports it (X2).

Encryption acceptance is the bootloader's decision, held in protected device
policy (spec 9.3). It may accept any mixture, require encrypted firmware,
require every block encrypted, or accept only plaintext transport. A producer's
none/firmware-only/all-block choice cannot weaken that policy. These choices do
not change signing authorization. New encryption runs require fresh salts;
the derived-key profile does not require a shared block-invocation ledger.

## Keeping this current

Update this page whenever the specification, a platform integration, or the threat model changes. External review is required before v0.1 is frozen.

# SUF2 security design

SUF2 separates three decisions: whether a transport block is well formed, whether its image was authorized by a trusted signing key, and whether the platform can safely run that image. Passing the first check does not imply either of the others.

The tables below map the [threat model](../reference/threat-model.md) to the [specification](../spec/suf2-specification.md). They describe design intent, not demonstrated protection. Platform assumptions are in [trust-chain.md](../reference/trust-chain.md), practical receiver choices in [design-guidelines.md](../implementers/design-guidelines.md), and planned checks in [conformance.md](../spec/conformance.md).

This analysis follows the region-table format defined by the specification.
Exact fields, encodings, bounds and algorithms belong there, not in this
threat mapping. See [implementation status](../project/implementation-status.md)
for implementation differences; current tests are not evidence of complete
conformance.

## Host packer boundary

The [host tools](../../host/README.md) provide Python and .NET CLIs, a
static browser dashboard, and an Avalonia desktop app that embeds that
dashboard. All require signing and emit the current profile's region manifest
and transport. Python, .NET and the dashboard can encrypt selected
blocks with a dedicated K_master, a fresh salt and HKDF-SHA-256; this does not
establish encrypted-producer conformance.
Python output and frozen dashboard fixtures are exercised with the portable
receiver library. The .NET self-check compares both CLIs, independently decrypts
their packages and verifies signatures with OpenSSL, optionally using the native
receiver verifier as well. These checks do not establish full conformance or platform assurance.

All producers preserve sparse address regions. Explicit gap filling adds
the selected bytes to the signed image.

The dashboard reads selected firmware and private keys locally and downloads
the package. It sends neither to a server and does not retain keys in browser
storage. Its default demo mode bundles the intentionally public development
signing key; anyone can sign with it, so it provides no product authorization.
The default encryption key is also public and provides no confidentiality.
Users can instead supply their own signing and master keys. That does not make
browser signing inherently trusted: the deployed page, browser and extensions
are part of the signing boundary. A compromised page could steal a selected
key or sign different firmware. Production signing belongs in a protected
offline pipeline or hardware signer.

The repository includes intentionally published test signing and AES keys in
[`secret/`](../../secret/README.md) for development builds. The dashboard's
public dedicated K_master fixture is separate from the legacy direct-AES key,
which current tooling rejects. These values are public credentials and
provide no security; products must provision their own keys.
Other generated private test keys remain local. Certificates are containers,
not a new trust model: [key identifiers](../spec/suf2-specification.md#61-identifiers)
select provisioned trust, never package-carried authorization. Separate protected
namespaces and rejection of invalid or unknown mappings prevent default-key
fallback. Placeholders do not select keys, and shorter selectors do not weaken
the underlying cryptography. Current test-key provisioning is described in
the [host tools](../../host/README.md).

## What SUF2 v0.1 covers

SUF2 is a firmware package format and bootloader verification profile. Version 0.1:

- **Mandatory authentication:** the ECDSA P-256 signature authorizes product identity, target familyID and every region start, length and SHA-256 digest. Exact received coverage and all stored region digests must pass before the image becomes bootable.
- **Sparse region images:** bounded maximal address regions form one authorized image. Gaps are not transferred, filled or hashed. Protected local policy still checks every range and whether special-region writes or excluded executable bytes are safe.
- **Optional transit encryption:** each selected block, including the manifest, uses AES-256-GCM with an HKDF-derived package key and an implicit block-number nonce. Its clear salt permits independent decryption before manifest arrival. Tags precede plaintext release or decrypted-manifest parsing. Producers can encrypt none, firmware only, all blocks or a selected mixture; protected receiver policy independently determines acceptance. Independent platform storage encryption is governed by [storage requirements](../spec/suf2-specification.md#83-storage-and-recovery-choices), not transit mode.
- **UF2-derived transport:** packages use distinct framing in a UF2-derived block layout. An integration may deliver those blocks over USB mass storage, serial, network or radio; the delivery protocol itself is not specified. Format recognition is not authentication.
- **Per-boot verification:** the bootloader keeps the signed region manifest and re-verifies every included installed region on every boot; no reception chunk map is required at final addresses.
- **Signed security-version input:** security_version is retained for separately defined platform rollback policy. Its presence does not provide protected counter state, advancement or enforcement.
- **Root of trust from the platform:** SUF2 does not protect the bootloader or trust anchor itself; the platform must satisfy the generic requirements in [trust-chain.md](../reference/trust-chain.md).

Not supplied by v0.1: anti-rollback enforcement or protected counter management, key revocation and rotation, at-rest keys or encryption mechanisms, independently versioned components or multi-package transactions, runtime isolation of the application, provisioning of the trust anchor, and authenticated bootloader updates. A platform may independently encrypt stored firmware and the retained manifest; authorization still checks their plaintext views. Multiple address regions share one manifest and commit decision.

## Sparse-image boundary

Each region digest is raw SHA-256 of its plaintext. The manifest signature binds
that digest to its start and length, so moving identical bytes requires new
signing authorization. Transport headers are not individually signed.
Encrypted physical storage does not change those digests: boot verification
must read the decrypted bytes that will execute and recover the exact signed
manifest. Hashing ciphertext or changing the execution decryption view after
verification would not establish the required authorization. At-rest key
protection and storage confidentiality remain platform responsibilities.
Exact received region coverage and every stored region digest must pass before
authorization; matching total lengths or hashes over pre-existing bytes cannot
replace missing reception. A valid AES-GCM tag alone remains provisional.

Transport chunk boundaries are not signed. Valid re-splitting of identical
regions may preserve the signed manifest, but a new encryption run needs a
fresh package salt and re-encryption of every encrypted block.
A recommended chunk size is not a security bound: validate the
[profile limits](../spec/suf2-specification.md#5-package-layout), payload coverage
and protected local capacity before using bounded storage or decryption buffers.

Manifest fragmentation removes a universal small region cap, not resource
limits. Each system establishes protected manifest-byte and fragment/metadata
capacities before reception; file metadata cannot enlarge them. Count
acceptance is local policy, not a format-prescribed maximum or equality rule,
and installed manifests remain subject to current bounds and policy at boot.
Fragment offsets are bounded local assembly positions; exact coverage
and successful signature verification of the complete manifest remain required.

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
During collection, conflict detection covers the complete original block.
GCM tags alone are unsuitable: altered ciphertext can retain a tag, and a
master-key holder can construct different valid ciphertexts with the same tag.
Canonical payload sizing follows the useful length; it does not make tags
full-block fingerprints.
Retained originals, full-block SHA-256 fingerprints or the conditional
[authenticated readback method](../spec/suf2-specification.md#authenticated-readback)
preserve this rule. Readback relies on the unchanged original plaintext and
context, not merely whatever bytes currently occupy candidate storage.
Closed-state incoming input is ignored without cryptography or readback.
Required local processing/storage failures still fail an uncommitted session.
This permits later failure after provisional writes, including destructive
recovery, rather than guaranteeing early detection of every mixed transfer.

The master key is dedicated HKDF input, not a directly used AES-GCM key.
Each encryption run uses a fresh CSPRNG salt and encrypts each selected
block number once. The old shared random-IV block-invocation ledger is not
required, but salt reuse repeats the derived key and can repeat nonces.
Random-salt collision risk grows with the number of runs under the same master
key; it is not zero or a promise of unlimited use. Changed content/headers and
failed encryption runs require a fresh salt. Exact ciphertext retransmission
does not. Derivation gives no forward secrecy: master-key extraction exposes
all its package keys, while package-key extraction alone need not expose the
master key. A receiver cannot prove salt freshness or prevent signed replay.

A cached package key remains bound to the session's validated encrypted
selection; neither a later encrypted block nor a plaintext placeholder can
silently rekey it. Exact selection and cache rules belong to
[package association](../spec/suf2-specification.md#4-package-association) and
[receiver behavior](../spec/suf2-specification.md#8-receiver-behavior).

The retained signed manifest includes all boot read ranges and digests.
Incoming metadata cannot raise protected region limits or fixed manifest
capacity. The [boot verification sequence](../spec/suf2-specification.md#92-boot-verification)
checks bounded structure, protected target/range policy, signature and installed
content before execution. No separate chunk map is needed at final addresses.
Reception and slot staging may still need a local
coverage/storage map; recovery must revalidate any mapping it needs. Store the
manifest and every included region durably before eligibility.

Known board section starts and permitted/exact sizes may add protected policy
constraints. Fixed buffer capacity never replaces range, signature,
coverage or plaintext-digest validation.

The product name is a stable readable code, not a digest.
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

## Responsibility allocation

The [threat model](../reference/threat-model.md) defines attacker capabilities;
the [trust-chain requirements](../reference/trust-chain.md#2-requirements-for-a-verified-boot-claim)
define what a verified-boot claim must establish. The table assigns the work
needed for those claims. "Required" is relative to the attacker's stated
capabilities, not a promise that the SUF2 library or current implementations already
provide the control. See [implementation status](../project/implementation-status.md) for what has
actually been built and tested.

| Claim | Responsibility | Accountable owner | Boundary |
| --- | --- | --- | --- |
| Authenticated update | Bound and validate individual blocks; authenticate encrypted content; authenticate the signed manifest against locally supplied policy | SUF2 core and crypto/key-port maintainers | The core implements block processing and manifest authentication, but ships no portable crypto or key-store implementation. The integration selects and adapts a maintained library, platform ROM service or hardware-accelerated provider; a custom cryptographic primitive is not appropriate. Trusted block and manifest policies are explicit inputs; key ports must expose only locally authorized keys. Library checks do not protect provisioning or policy. |
| Authenticated update | Collect one package, detect conflicting duplicates, authorize destinations, verify exact manifest/image coverage and every signed region digest | Bootloader integrator | These are bootloader responsibilities. The [RP2](../../firmware/boards/rp2/suf2-boot/) and [ESP32-S3](../../firmware/boards/esp32s3/suf2-boot/) demos implement their own private collection and image checks using the SUF2 APIs. Manifest authentication alone does not authorize an image. |
| Authenticated update | Choose product identity, target family, permitted regions, trusted signing keys and encryption acceptance | Product security authority and bootloader integrator | These are local decisions, not package-selected trust. The platform must protect the policy values and key mapping from the attacker in scope. |
| Safe installation | Map signed regions to real storage; keep the candidate ineligible while it changes; durably retain the exact manifest and destination association; verify the final destination before committing eligibility | Bootloader integrator and storage/platform owner | Installation and journaling belong to the bootloader, not the SUF2 core. The demos provide private implementations, not a reusable bootloader API. Integration must validate the hardware callbacks, flash layout, erase/program behavior and commit guarantees. |
| Verified boot | Reach a trusted verifier on every boot path, verify the installed image against protected policy, and keep checked bytes unchanged through handoff | Bootloader integrator and platform owner | The library can verify when called; it cannot ensure every path calls it or prevent bytes changing afterward. Each mutable boot stage must be authenticated by an earlier trusted stage or protected as the root of trust. |
| Verified boot | Protect the trust anchor and boot policy; provision the intended keys and device identity; account for debug, ROM, recovery and alternate boot paths | Hardware/platform and manufacturing/provisioning owners | Select hardware and configuration that enforce the claimed attacker boundary. Every reachable path must provide equivalent authorization and integrity or be disabled against that attacker. |
| Safe failure and recovery | Fail closed; ensure an interrupted or rejected candidate cannot boot; provide independent trusted recovery before destructive writes can remove the only working image | Bootloader integrator and platform owner | Recovery is not a library parser feature. An inactive slot is one option; a separate trusted recovery path is another. Recovery must preserve the same authorization policy. |
| Assurance claim | State attacker capabilities and excluded capabilities; test parser, storage, interruption, boot paths and the real device configuration | Product/integration owner | Unit tests and simulations are useful but do not establish hardware behavior. A verified-boot claim needs evidence for the selected board, provisioning and every reachable boot path. |

### Product-dependent and defense-in-depth controls

These are not universal SUF2 v0.1 requirements. Make them requirements when the
product's threat model or availability goals call for them.

| Control | Primary owner | When it matters |
| --- | --- | --- |
| A/B slots or another interruption-safe installation strategy | Bootloader integrator and storage/platform owner | Prefer when preserving the previous application during update is an availability requirement. Destructive recovery is acceptable only when independent trusted recovery is ready before writes begin. |
| Protected anti-rollback state and interruption-safe counter advancement | Product security authority and hardware/platform owner | Needed when older but correctly signed firmware must be rejected. SUF2's signed `security_version` supplies an input, not a protected counter or enforcement mechanism. |
| Encrypted storage and protected at-rest keys | Hardware/platform owner | Needed when confidentiality of stored firmware or device secrets is in scope. Transit encryption does not provide it. |
| Debug/readout restrictions, tamper response, fault and side-channel resistance | Hardware/platform owner | Select according to physical-access capabilities. If an attacker in scope can rewrite the verifier or bypass it, these controls become necessary for the verified-boot claim rather than optional hardening. |
| Runtime isolation or remote attestation | Platform and product architecture owners | Needed only for separate runtime-compromise or remote-evidence objectives; signature-based verified boot alone does not provide either. |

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
| O7 Confidentiality at rest | **Not provided by SUF2:** a platform may supply encrypted storage independently |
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
| U1 | Mitigated | Mandatory signature check against a provisioned key; no unsigned mode | spec 7, 9 | S1a–S1j, S2–S10, S24–S26, S28 |
| U2 | Mitigated | Complete manifest signature, signed target matching, exact manifest/region coverage, stored region digests and encrypted-block tags. Transport chunking is not signed authorization | spec 3–7, 9 | S1a–S1j, S33–S35, S37, T73a–T73d, I1, I4–I8, I9–I10, E1, E2–E3, E11–E13, E18–E23, E24–E26, E27–E31, T62a–T62b, T65, T69, T78–T83 |
| U3 | Mitigated | One-update collection, address ordering, count/duplicate and encrypted salt/key checks, exact coverage and signed region digests. Matching-salt or signed-only mixed content may pass early checks but cannot authorize different region content or missing/extra ranges. Pre-manifest input remains provisional; other families are filtered | spec 4, 5, 8 | T2, T19–T20, T3, T31, T48, T62a–T62b, T63, T65, T68 |
| U4 | Mitigated | Originals, fingerprints or qualifying authenticated readback preserve duplicate identity during collection. Closed input is ignored without comparison; required local failures still prevent commit. Missing global indices or manifest/image bytes cannot authorize firmware | spec 8 | V5–V8, V17–V18, V41a–V41e, V42a–V42b, V43a–V43b, V44a–V44c, V45–V46, V47a–V47f, T1, T13–T15, T21, T22a–T22c, T23–T30, T46, T47a–T47d, T71, T74, T75a–T75c, T76–T83, I2, I3 |
| U5 | Partial | Fixed encodings, checked arithmetic and protected resource limits; allocation is an implementation choice. Evidence depends on fuzzing, not the format alone | DG 1 | T4, T5–T6, T7, T8–T9, T16–T17, T32–T35, T78–T83; fuzzing plan (gap) |
| U6 | Mitigated | Explicit types separate manifest offsets from image addresses at any global index. Preconfigured limits bound assembly/staging; signed ranges and exact coverage govern authorization. Sparse headers cannot authorize protected or gap writes | spec 3–6, 8; TC 2 | T17, T50, T54–T56, T57–T59, T61, T65, T69, T70, T78–T83, I8, I9–I10, E18, S16, S34, B17, B29, B30–B33 |
| U7 | Partial | Protected limits and documented local reset events bound resource use. Someone with access to the update interface can still keep the device in update mode | spec 8; DG 5 | T14, T15, T18 |
| U8 | Partial | Every candidate/final region is verified against the signed table. All included bytes and exact signed region manifest must be durable before eligibility and unchanged through commit/use and handoff; needed staging maps are separately bounded and validated | spec 9; DG 2; TC 2 (item 5) | I7, I9, B9, B25–B28, B29, B30, B33 |
| U9 | Partial | The loader does not export keys or protected plaintext; protection against extraction through physical access or side channels is not guaranteed by the package profile | DG 8; TC 2 | B10; platform review |
| U10 | Platform | Security configuration must be stored and protected as part of the platform policy; package metadata cannot change it | spec 6, 9; TC 2 | B12; platform review |
| U11 | Partial | Generic error handling must not disclose secrets; timing and side-channel behavior require cryptographic-library and platform review | DG 7, 8 | side-channel review (gap) |
| U12 | Platform | Normal update-mode requests and update-interface commands must not bypass package authorization or grant privileges | DG 5; TC 2 | B14; platform review |
| U13 | Mitigated | Protected bounds and block tags precede provisional plaintext use. Complete manifest signature, policy, coverage and region digests precede eligibility. Unauthenticated input may still cause flash wear or old-image loss under destructive recovery | spec 6, 8, 9 | S1a–S1j, T5–T6, E1, E2–E3, E13, E19, E27–E30, I6, T36, T37a–T37c, T38–T39, T78–T83 |

### Distribution and host

| ID | Treatment | How | Reference | Test |
| --- | --- | --- | --- | --- |
| H1 | Mitigated | Signature verification and signed familyID matching the protected target and every collected block, including signed-only packages; boot rechecks retained familyID | spec 3, 6, 9 | S1g, S37, T73a–T73d, B35, I1, V40a–V40c |
| H2 | Accepted | Signed security_version permits separately specified policy, but v0.1 defines no anti-rollback enforcement or protected counter management | spec 6.3, 12 | B8, V38 (document acceptance without enforcement), S1f |
| H3 | Mitigated | Canonical signed product name checked against protected local policy. Informational creator/timestamp metadata is not authorization | spec 6, 9 | S15, S30–S31, S32, V31, V33, PR10 |
| H4 | External | Delivery-service availability | none | none |
| H5 | External | Host tools must treat packages as untrusted input; host-tool hardening is outside the device profile | DG 1 | host-tool tests (separate) |
| H6 | Accepted | Encryption hides only selected content. Manifest encryption hides its serialized content, not clear transport headers or traffic. Repeated salts correlate encrypted blocks; plaintext region digests permit guess confirmation | spec 3, 6 | none |

### Signing and keys

| ID | Treatment | How | Reference | Test |
| --- | --- | --- | --- | --- |
| K1 | Accepted | Guidance on offline keys; several keys may be provisioned, but there is no revocation or rotation | DG 6; TC 6 | none |
| K2 | External | Build and signing pipeline security | none | none |
| K3 | Partial | Test keys are labelled, and production configurations must reject them | DG 6; TC 6 | B20 (planned; not yet run) |
| K4 | Accepted | A key per product or fleet segment limits the blast radius compared with one fleet-wide key, but extraction exposes packages protected by that key across its devices. Hardware resistance to key extraction is a platform concern | DG 6 | platform key-extraction review |
| K5 | Partial | Dedicated masters, fresh salts and actual global-index nonces separate runs and types. One session derivation binds exact ID/salt; cleanup waits for closed collection and completed encrypted work. No silent rederivation or fallback. Salt-collision/GCM limits remain; receivers cannot prove salt freshness | spec 7; DG 6 | PR11a–PR11c, PR12–PR15, PR20–PR21, E27–E31, T68, T69, T72, V39a–V39f, V44a–V44c, V46 (planned; not yet run) |
| K6 | Mitigated | Only provisioned keys are trusted. Separate protected signing/encryption mappings and rejection of invalid, unknown or duplicate assignments prevent default-key fallback; plaintext placeholders never select keys | spec 6.1, 9 | S8–S10, S29, E4, V30, T64, PR7–PR8 |
| K7 | Partial | Published incompatible formats need per-block discrimination before writes; no backward-compatibility guarantee is made for unpublished changes. Failed GCM never falls back to plaintext. Local policy enforces encryption independently of signed region authorization | spec 7, 9, 11 | S11–S14, S23, S33, E5–E7, E15, E17, T49 |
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
| P4 | Platform | SUF2 encryption is transit-only. Independent encrypted storage may protect confidentiality, but verification must use the decrypted execution view and exact signed manifest; at-rest keys and mechanisms are outside SUF2 | spec 8.3, 9.2, 12 | B36a–B36c, B37a–B37c, B38a–B38c; platform review |
| P5 | Partial | Staging, inactive slots or destructive recovery are platform choices. The old image may be lost; incomplete candidates remain ineligible and independent trusted recovery is required when needed | spec 8.3; DG 3 | B1, B2a–B2d, B5, B23–B25 |
| P6 | Accepted | Verification failure enters recovery; watchdogs and health checks are the integrator's job | DG 3, 5 | none |
| P7 | Accepted | Hardware attacks are outside the v0.1 profile | none | none |
| P8 | Mitigated | Reception completeness is discarded on reset. Installation recovery may reuse a complete stored candidate only after re-authenticating it and its manifest under current policy; journals never authorize firmware | spec 8.2–8.3; DG 3 | B2a–B2d, B11, B27, T15, T29 |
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
| A rejected or interrupted update never leaves a bootable partial image | Fault-injection tests (B2a–B2d) |
| Candidate verification and any source re-verification preserve checked bytes through commit/use | Tests I7, B9, B25 and a hardware review of TC 2 item 5 |
| A forged or corrupted journal cannot cause an unverified boot | Test B11 |
| Device security policy cannot be changed through package or recovery input | Test B12 and platform review |
| Recovery paths do not bypass authorization or protected-state checks | Test B13 and platform walkthrough |
| Normal update-mode requests do not grant privileges beyond selecting the update path | Test B14 |
| The parser and out-of-order flash writes handle hostile input safely | A fuzzing plan (to be written) and applicable tests T1–T35 |
| Hardware boot protection gives the integrity described above | Each platform's documentation and a hardware walkthrough |
| Per-boot verification of large images is fast enough | Measurement on each target |
| Device secrets resist physical extraction and secret-dependent timing | Platform and cryptographic-library review |
| Repeated updates do not exceed the target's flash endurance assumptions | Target-specific endurance analysis |

Known gaps: executable fuzzing and producer-test harnesses (PR1, PR11a–PR11c, PR12–PR16, K5), platform assurance tests (including B20–B21), a side-channel review (U11), flash-endurance analysis (P13), provisioning evidence (P10), recovery-path tests (P12), and platform walkthroughs. B14 covers the normal update-mode request in U12.

## Decisions for v0.1 and future work

Fixed for v0.1:

- Signed security_version but no required anti-rollback enforcement or protected counter management (H2, P14); no key revocation or rotation (K1, K8, K9). At-rest encryption may be supplied by the platform, not SUF2 (P4).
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

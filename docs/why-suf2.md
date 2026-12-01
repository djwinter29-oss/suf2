# Why SUF2?

UF2 makes firmware easy to copy onto many microcontrollers, often by dragging a file onto a device that appears as a USB drive. A project may want to keep that update process while ensuring that only firmware approved by its maker can run. SUF2 is a draft UF2-derived format for adding that check.

## When SUF2 may fit

SUF2 may suit a project that wants to keep a UF2-style file-copy workflow and share one set of package and receiver rules across its tools and devices. It assumes the platform already has, or will provide, a trusted key and a loader that enforces verification.

If a project already uses a secure-update system that meets its needs, changing formats just to use SUF2 may not be worthwhile. SUF2 is also not a complete bootloader or recovery solution.

## What SUF2 adds

A SUF2 package carries a signed manifest authorizing an image's identity, target and address regions. The device checks it with a key it already trusts, requires exact reception coverage and compares every installed region with its signed digest before letting it boot. The [specification](spec/suf2-specification.md#6-manifest) defines the fields and their encodings.

That check happens again before every application start.

Signing is always required; transit encryption is optional per block. A fresh package key and self-contained block context permit decryption without receiving the manifest first. The [cryptographic construction](spec/suf2-specification.md#7-cryptographic-construction) defines how. A platform may separately encrypt stored firmware and the retained manifest, while verification uses their plaintext views under the [storage rules](spec/suf2-specification.md#83-storage-and-recovery-choices). Plaintext region digests permit confirmation of guessed content; encrypting the manifest in transit hides those bytes but not the clear transport headers.

The region-table draft permits a bounded set of maximal contiguous address regions without filling their gaps. A region may span many flash sectors. Binding addresses and lengths separately from plaintext digests means moving identical bytes requires new signing authorization, while changing transport chunk boundaries need not. See [implementation status](status.md) for the prototypes' sparse-region support and limits.

The receiver rules also cover blocks arriving out of order or more than once, and unrelated blocks mixed into a transfer.

## What your bootloader chooses

SUF2 makes several designs possible without requiring any one of them. Your bootloader decides:

- **When to process blocks.** Buffer the whole package and validate it before touching application flash, stage encrypted blocks for later, or process chunks as they arrive while keeping the candidate non-bootable until the final checks pass.
- **Where to store the image.** Use plaintext staging, an inactive application slot or destructive recovery. Destructive recovery saves storage but can lose the old application after a failed transfer, so recovery must not depend on that application.
- **Which encryption choices are accepted.** Accept any mixture, require encrypted firmware with either manifest mode, require every block encrypted, or accept only signed-only packages on a device with no AES key. This is a protected device policy setting; a producer's choice cannot change it.

See the [design guidelines](implementers/design-guidelines.md#2-receive-verify-then-commit) for the trade-offs.

## Why use UF2?

UF2 is familiar in microcontroller workflows, including copying a file to a device that presents itself as a drive. SUF2 retains its block layout and file-copy workflow, but uses distinct framing. The result is not a standard UF2 file: ordinary UF2 parsers and loaders do not recognize it. A SUF2-aware receiver is required; the [transport profile](spec/suf2-specification.md#3-uf2-derived-transport-profile) defines recognition and parsing.

SUF2 is aimed primarily at USB firmware updates. It favors a simple format and an easy update workflow over maximum payload efficiency: USB is fast enough that inherited UF2 overhead is usually acceptable. This is a deliberate trade-off, not a requirement to use USB. Other transports can carry the blocks, but their bandwidth and storage costs need separate consideration.

Physical access also changes the recovery trade-off. Unlike an unattended
remote update, a USB file-copy update usually has someone nearby who can retry
the transfer. Some products can therefore accept losing the old application
during an interrupted update, as long as an independent trusted recovery path
remains usable. That can make single-slot destructive recovery practical on
storage-constrained devices. It is not a universal USB assumption: products
that need continuous application availability must choose a storage and recovery
strategy that preserves it. A cable and a nearby user do not establish firmware
authorization or relax verification requirements.

Useful chunk sizes can accommodate different flash programming units without changing the physical block. Repeating package encryption context in each selected block costs space but retains independent arbitrary-order decryption. The specification owns the [payload bounds](spec/suf2-specification.md#payload-size) and [chunking rules](spec/suf2-specification.md#5-package-layout).

This matters because dragging one file does not create a sequential stream at
the receiver. An encrypted block must be decryptable without its predecessor
or the manifest arriving first. Each carries the context needed for that
operation, while its global block number selects its nonce. Successful
decryption still does not authorize an image: the complete signed manifest,
local policy, exact coverage and region digests must all pass before boot
eligibility.

Provisioning-assigned key selectors keep the format compact without making keys weaker. They select protected local keys, not key material or globally unique identities. Distinct encrypted selections and plaintext placeholders avoid ambiguous lookup behavior; the [identifier rules](spec/suf2-specification.md#61-identifiers) define valid values.

The family ID describes the target MCU, as in ordinary UF2, rather than block type. Signing it stops relabeling a signed-only package for another family, such as a different RP2350 execution architecture, even when targets share signing keys and product policy. A readable product code supplies stable product identity; creator and timestamp are information, not proof of identity or freshness. Encryption choices do not change that authorization. Different salts reject mixed encrypted runs early, but matching salts are not signing authorization: exact coverage and final digests still decide acceptance. Earlier writes remain provisional.

Two constraints shape the receiver rules:

- **The file may not arrive in image order.** During a USB mass-storage copy, host filesystem writes can deliver UF2 sectors in any order, repeat them, or mix them with unrelated sectors. The manifest may arrive last. SUF2 therefore does not rely on ascending block order or manifest-first delivery; this is about sector-write order, not USB packet reordering.
- **Small, low-cost MCUs may not have room to cache an image.** Some boards lack RAM for the whole package/image and spare flash for a separate staging copy. SUF2 therefore permits receiving one complete transport block, validating it and immediately writing its useful plaintext to permitted candidate flash, even before the manifest arrives. Immediate means after local bounds, session, encryption-policy and applicable GCM checks, not writing raw or incomplete packets. Bounded working buffers, completeness/duplicate/coverage metadata and safe flash handling are still needed. Writes remain provisional until manifest and final image verification pass. If the application area is overwritten directly, the old image may be lost; boot eligibility must stay invalid and independent trusted recovery must remain available. The [resource examples](spec/suf2-specification.md#84-resource-estimates-informative) show the remaining costs.

Explicit block types distinguish firmware addresses from local manifest storage. Fixed numbering makes image staging slots predictable before manifest arrival, without an unused manifest slot or extra allocation map. A shared global namespace also prevents nonce reuse between block types; storage-slot indices are not cryptographic indices. These choices simplify bounded receivers without constraining arrival order. Exact type, index and address rules belong to [package layout](spec/suf2-specification.md#5-package-layout).

The addresses follow UF2, but the first magic and payload are SUF2-specific whether plaintext or encrypted. A SUF2-aware receiver must recognize the framing, extract the image bytes and perform the required checks. The retained `not main flash` flag is an additional safeguard, not standard UF2 compatibility or authentication.

## How SUF2 relates to other projects

These projects solve related but different parts of firmware delivery and boot security. They are examples, not a ranking, and their capabilities depend on platform and configuration.

| Project | What it provides | How it relates to SUF2 |
| --- | --- | --- |
| [UF2](https://github.com/microsoft/uf2) | The block format and file-based update workflow. | SUF2 derives its block layout and file-copy workflow from UF2, with a custom first magic, signed package format and receiver rules. |
| [TinyUF2](https://github.com/adafruit/tinyuf2) | UF2 bootloader workflows for supported microcontrollers. | TinyUF2 addresses the device-side UF2 workflow. A device would need SUF2-aware verification to accept SUF2 packages securely. |
| [MCUboot](https://github.com/mcu-tools/mcuboot) | A secure-boot and update framework with its own image format and host tools. | MCUboot defines an image format within its boot/update framework; SUF2 defines how authenticated firmware is packaged and received in UF2-derived blocks. |
| [wolfBoot](https://github.com/wolfSSL/wolfBoot) | A secure-boot and firmware-update solution for supported platforms. | wolfBoot supplies a bootloader and update framework; SUF2 defines the UF2-derived package and required checks, leaving bootloader implementation and recovery to the platform. |
| [Raspberry Pi Pico encrypted-bootloader example](https://github.com/raspberrypi/pico-examples/tree/master/bootloaders/encrypted) | A signed and encrypted UF2 example for RP2350 using the chip's ROM secure-boot facilities. | It demonstrates a platform-specific approach. SUF2 aims to describe a package profile that can be used across platforms, with boot enforcement still supplied by each platform. |

<a id="why-a-bounded-single-block-manifest"></a>

## Why a separate manifest?

SUF2 uses a dedicated manifest rather than wrapping an existing signed-image format such as MCUboot's. That keeps its structure bounded, at the cost of dedicated tooling rather than reuse of an existing image ecosystem.

Only used region entries are serialized. Larger manifests may span several transport blocks, so the file format does not impose a small universal region cap. The [manifest definition](spec/suf2-specification.md#6-manifest) owns the layout, encoding bounds and fragment rules.

For a given system, the bootloader establishes protected manifest-byte and
fragment capacities before receiving anything; incoming or retained metadata
cannot enlarge them. The file records its actual region count. Whether the
system requires an expected count or permits several counts is local policy,
as are board-specific starts and sizes. None of these choices permits merging
across gaps or discarding loaded bytes.

The signed security_version reserves a product security counter now,
so an integrator can add separately specified rollback policy later without
changing the manifest layout. It is not a
timestamp or format version, and its presence alone provides no anti-rollback:
protected state, counter advancement, recovery and install/boot enforcement
remain platform responsibilities outside this profile.

The signed region table is retained within the manifest and directly supplies boot read ranges and digests. Transport chunk boundaries need not survive installation. Reception and chunk-slot staging still require bounded exact-coverage/storage metadata; recovery may need that local map until copying finishes. It cannot authorize firmware independently.

Encryption settings live in transport, not signing authorization. The same signed regions may use different master keys, encryption coverage or valid chunking, subject to device policy. Fresh-salt rebuilds avoid nonce reuse without a shared block-invocation ledger. A per-block discriminator rejects incompatible contracts before writes; the [compatibility rules](spec/suf2-specification.md#11-releases-and-compatibility) define that boundary.

Manifest offsets support exact assembly without making type depend on a
block's index. Every fragment must fit the system's protected capacity, and
signature verification waits for the complete serialized manifest. Both types
share global numbering to keep deterministic nonces unique. This flexibility
costs coverage and storage-mapping metadata; it does not require one RAM buffer
or a particular staging layout.

A session-bound package-key cache avoids repeated HKDF work without making
decryption depend on manifest arrival. Separating collection from processing
also lets buffered receivers defer derivation. Cache and selection lifecycle
rules belong to [receiver behavior](spec/suf2-specification.md#8-receiver-behavior).

GCM tags alone cannot identify duplicates: changed ciphertext may retain a tag,
and a master-key holder can construct different valid ciphertexts with equal
tags. Canonical payload declarations remove needless header variation, not
that problem. Originals and full-block fingerprints preserve identity.

Conditional readback can instead reauthenticate a processed block and compare
its exact original context/plaintext. This trades metadata for authentication
and stable reads during collection. After collection closes, input is ignored
without comparison; duplicate-only evidence is no longer needed. The
[session rules](spec/suf2-specification.md#82-sessions) define the conditions,
and the [resource estimates](spec/suf2-specification.md#84-resource-estimates-informative)
show the costs.

## Limits

- SUF2 encryption protects selected content in transit. Storage confidentiality may be provided independently by the platform; SUF2 does not define at-rest keys or mechanisms. Fresh-salt derivation replaces the shared block-invocation ledger, not all cryptographic limits: salt collisions and per-derived-key GCM limits remain. Master-key compromise exposes all its package keys; this is not forward secrecy.
- A valid signature does not prevent replay of an older signed image. The signed security_version is available for platform policy, but v0.1 defines no anti-rollback enforcement or protected counter management.
- Package authentication is not the same as secure boot. The platform must protect the loader and trusted key, enforce its own policy, and ensure the bytes checked are the bytes that run.
- UF2 and transport metadata remain visible, including the target MCU family, addresses, useful lengths, block count, master-key identifier and repeated salt. The manifest is visible only when sent plaintext.
- Interrupted reception requires the whole package to be sent again. A bootloader may recover an interrupted installation from a complete stored candidate, but must re-authenticate it first.
- Sparse regions do not authorize writes to arbitrary addresses or execution from unchecked gaps. Device configuration words require explicit local policy and safe programming/readback; a signature is not permission to provision security settings.

For current implementation compatibility, evidence and release availability,
see [project status](status.md).

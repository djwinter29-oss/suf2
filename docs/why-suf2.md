# Why SUF2?

UF2 makes firmware easy to copy onto many microcontrollers, often by dragging a file onto a device that appears as a USB drive. A project may want to keep that update process while ensuring that only firmware approved by its maker can run. SUF2 is a draft UF2-derived format for adding that check.

## When SUF2 may fit

SUF2 may suit a project that wants to keep a UF2-style file-copy workflow and share one set of package and receiver rules across its tools and devices. It assumes the platform already has, or will provide, a trusted key and a loader that enforces verification.

If a project already uses a secure-update system that meets its needs, changing formats just to use SUF2 may not be worthwhile. SUF2 is also not a complete bootloader or recovery solution.

## What SUF2 adds

A SUF2 package carries one signed manifest containing a product name, target familyID, security_version, informational creator/timestamp and one to four region entries. Each entry signs a start address, length and SHA-256 digest of that region's plaintext. The device checks the signature with a key it already trusts, requires exact reception coverage and compares every installed region with its signed digest before letting it boot.

That check happens again before every application start.

Signing is always required. In the revised draft, encryption is chosen per block: a producer can encrypt none, firmware only, all blocks including the manifest, or a selected mixture. Each encryption run derives an AES-256-GCM package key with HKDF-SHA-256 from a provisioned master key and a fresh 16-byte salt. Every encrypted block repeats that salt and carries its own tag; its nonce is constructed from blockNo, so decryption does not need the manifest first. Installed firmware and the retained signed manifest are plaintext. Plaintext region digests permit confirmation of guessed content; encrypting the manifest hides those bytes but not the clear transport headers.

The region-table draft permits up to four maximal contiguous address regions without filling their gaps. A region may span many flash sectors. The signature binds addresses and lengths separately from each raw plaintext digest, so moving identical bytes requires new signing authorization. Transport chunk boundaries may change without re-signing identical region data. This is a draft change, not implemented sparse support.

The receiver rules also cover blocks arriving out of order or more than once, and unrelated blocks mixed into a transfer.

## What your bootloader chooses

SUF2 makes several designs possible without requiring any one of them. Your bootloader decides:

- **When to process blocks.** Buffer the whole package and validate it before touching application flash, stage encrypted blocks for later, or process chunks as they arrive while keeping the candidate non-bootable until the final checks pass.
- **Where to store the image.** Use plaintext staging, an inactive application slot or destructive recovery. Destructive recovery saves storage but can lose the old application after a failed transfer, so recovery must not depend on that application.
- **Which encryption choices are accepted.** Accept any mixture, require encrypted firmware with either manifest mode, require every block encrypted, or accept only signed-only packages on a device with no AES key. This is a protected device policy setting; a producer's choice cannot change it.

See the [design guidelines](implementers/design-guidelines.md#2-receive-verify-then-commit) for the trade-offs.

## Why use UF2?

UF2 uses 512-byte blocks and is familiar in microcontroller workflows, including copying a file to a device that presents itself as a drive. SUF2 retains that layout and file-copy workflow, but changes the first magic word to ASCII `SUF2` (`0x32465553`). The result is not a standard UF2 file: ordinary UF2 parsers and loaders do not recognize it. A SUF2-aware receiver is required.

SUF2 is aimed primarily at USB firmware updates. It favors a simple format and an easy update workflow over maximum payload efficiency. Carrying 256 image bytes in each 512-byte block gives overhead comparable to common 256-byte-payload UF2 packages; UF2 also permits other payload sizes. This is a deliberate trade-off, not a requirement to use USB: other transports can carry the blocks, but their bandwidth and storage costs need separate consideration.

The draft recommends 256-byte image chunks for common flash programming pages, normally declaring a 300-byte payload: 44 header bytes plus 256 useful bytes. It permits 1 to 432 useful image bytes per block, including mixed lengths. The declared payload must cover those bytes, be 4-byte aligned and fit the 476-byte data area. Short chunks may retain padding or declare less; the physical block stays 512 bytes. Repeating a 16-byte salt instead of a 12-byte nonce costs four header bytes but retains independent arbitrary-order decryption.

Signing and encryption key IDs are provisioning-assigned unsigned 32-bit integers from 1 to 0xFFFFFFFF. They select protected local keys, not key material or globally unique identities. Each namespace rejects zero, duplicate and unknown assignments. Encryption ID zero is reserved for plaintext placeholders, avoiding a second meaning for that value; flags still select encryption. Shorter IDs do not change P-256 signatures or AES-256 key strength.

The first magic identifies SUF2; the outer family ID identifies the target MCU, as in ordinary UF2. The same familyID is signed in the manifest and must match every collected block and protected target configuration, including at boot. This stops relabeling a signed-only package for another family, such as a different RP2350 execution architecture, even when both targets trust the same signing key and product name. Changing the signed family requires new signing authorization; choosing plaintext or encrypted transport does not change it. The signed product name authorizes the product. It is a stable, readable fixed-width 12-byte ASCII code, zero-padded when shorter; a full 12-character name needs no null. Case and spaces matter; empty requires explicit local acceptance. Creator and timestamp are signed information, not proof of identity or freshness. Different salts reject mixed encrypted runs early, but signed-only mixing or a master-key holder's matching-salt content may fail only at exact-coverage or final region-digest checks. The salt is not signing authorization. Earlier writes remain provisional.

Two constraints shape the receiver rules:

- **The file may not arrive in image order.** During a USB mass-storage copy, host filesystem writes can deliver UF2 sectors in any order, repeat them, or mix them with unrelated sectors. The manifest may arrive last. SUF2 therefore does not rely on ascending block order or manifest-first delivery; this is about sector-write order, not USB packet reordering.
- **Small, low-cost MCUs may not have room to cache an image.** Some boards lack RAM for the whole package/image and spare flash for a separate staging copy. SUF2 therefore permits receiving one complete 512-byte block, validating it and immediately writing its useful plaintext to permitted candidate flash, even before the manifest arrives. Immediate means after local bounds, session, encryption-policy and applicable GCM checks, not writing raw or incomplete packets. Bounded working buffers, completeness/duplicate/coverage metadata and safe flash handling are still needed. Writes remain provisional until manifest and final image verification pass. If the application area is overwritten directly, the old image may be lost; boot eligibility must stay invalid and independent trusted recovery must remain available. The [resource examples](implementers/design-guidelines.md#9-resource-planning) show the remaining costs.

Image-typed blocks keep UF2's address convention: `targetAddr` identifies where their plaintext belongs, whether encrypted or not. Manifest-typed blocks instead carry byte offset zero within a bootloader-selected manifest buffer. Type comes from transport flags and must agree with this profile's fixed positions: manifest zero, images 1 ... N. Keeping both checks rejects role/index confusion, while fixing zero makes image slot i - 1 available even before manifest arrival. Staging needs only S x N bytes, without an unused manifest slot or index-to-slot allocation map. Arrival order remains arbitrary, and local mappings must preserve authenticated target addresses. Manifest and image nonces share the same global numbering; staging-slot indices must not be used as nonces.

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

## Why a bounded single-block manifest?

SUF2 uses a dedicated manifest rather than wrapping an existing signed-image format such as MCUboot's. That keeps its structure bounded, at the cost of dedicated tooling rather than reuse of an existing image ecosystem.

The manifest has a 56-byte header, R entries of 40 bytes and a final 64-byte signature: 160, 200, 240 or 280 bytes for one to four regions. Only used entries are serialized, and even the largest manifest fits in one transport block. More than four maximal regions are rejected without filling gaps or discarding data. Each region uses chunks of 1 to 432 bytes; 256 remains a recommendation.

A bootloader knows its protected maximum R_max, not an exact incoming count.
It allocates fixed capacity M_max = 120 + 40 x R_max and accepts any
1 <= R <= R_max with exactly M = 120 + 40 x R useful bytes. With R_max = 4
the buffer is 280 bytes, even when a package uses fewer regions. This avoids
rejecting a changed toolchain layout merely because its maximal region count
decreases. It does not permit merging across gaps, discarding bytes or resizing
from untrusted input. Board-specific starts and size constraints may further
restrict accepted regions; range, signature and content checks remain mandatory.

The four-byte signed security_version reserves a product security counter now,
so an integrator can add separately specified rollback policy later without
changing the manifest layout. Zero is a valid initial value. It is not a
timestamp or format version, and its presence alone provides no anti-rollback:
protected state, counter advancement, recovery and install/boot enforcement
remain platform responsibilities outside this profile.

The signed region table is retained within the manifest and directly supplies boot read ranges and digests. Transport chunk boundaries need not survive installation. Reception and chunk-slot staging still require bounded exact-coverage/storage metadata; recovery may need that local map until copying finishes. It cannot authorize firmware independently.

Encryption settings live in each block's transport header, not the signed manifest. The same signed regions may use different master keys, encryption coverage or valid chunking, subject to device policy. Changed encryption inputs require a fresh salt and complete encrypted-block rebuild, but not a shared block-invocation ledger. Image flags 8/9 and manifest flags 10/11 distinguish this typed profile from earlier drafts before writes. No current packer or receiver implements it. The [specification](spec/suf2-specification.md#3-uf2-derived-transport-profile) gives the exact layout.

Future multi-block manifests need bounded, exact fragment coverage,
verification after full assembly and a new per-block revision discriminator
with its own numbering rules. That future requirement does not justify
arbitrary manifest positions or extra staging metadata in this single-block
profile. It accepts only one complete manifest at index and offset zero.

The receiver binds the first encrypted block's nonzero master-key ID and exact
salt, derives K_pkg once when processing encrypted content, and reuses it only
for that session. Every subsequent encrypted block must match both values;
plaintext placeholders cannot reset them. An all-zero generated salt remains
valid. Buffered reception may defer derivation, and signed-only sessions need
none. This removes repeated HKDF work without making decryption depend on
manifest arrival.

GCM tags are not substitutes for full-block duplicate fingerprints. Changed
ciphertext may retain a tag, and even a valid tag does not authenticate
payloadSize. A master-key holder can also construct different authenticated
ciphertexts with the same tag. Tag-only comparison would silently weaken the
conflicting-original-block rule. Receivers instead compare retained 512-byte
blocks or keep SHA-256 fingerprints covering every original byte, including
headers and padding; this cost remains 32 bytes per block when fingerprints
are used.

## Limits

- Encryption protects only selected block content in transit, not while stored on the device. Fresh-salt derivation replaces the shared block-invocation ledger, not all cryptographic limits: salt collisions and per-derived-key GCM limits remain. Master-key compromise exposes all its package keys; this is not forward secrecy.
- A valid signature does not prevent replay of an older signed image. The signed security_version is available for platform policy, but v0.1 defines no anti-rollback enforcement or protected counter management.
- Package authentication is not the same as secure boot. The platform must protect the loader and trusted key, enforce its own policy, and ensure the bytes checked are the bytes that run.
- UF2 and transport metadata remain visible, including the target MCU family, addresses, useful lengths, block count, master-key identifier and repeated salt. The manifest is visible only when sent plaintext.
- Interrupted reception requires the whole package to be sent again. A bootloader may recover an interrupted installation from a complete stored candidate, but must re-authenticate it first.
- Sparse regions do not authorize writes to arbitrary addresses or execution from unchecked gaps. Device configuration words require explicit local policy and safe programming/readback; a signature is not permission to provision security settings.

## Project status

SUF2 is a design-stage proposal, not a reviewed or hardware-validated product. For prototype compatibility, see [specification section 13](spec/suf2-specification.md#13-open-items). The [documentation index](README.md) gives the reading order.

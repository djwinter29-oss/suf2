# Why SUF2?

UF2 makes firmware easy to copy onto many microcontrollers, often by dragging a file onto a device that appears as a USB drive. A project may want to keep that update process while ensuring that only firmware approved by its maker can run. SUF2 is a draft profile for adding that check to UF2.

## When SUF2 may fit

SUF2 may suit a project that wants to keep distributing UF2 files and share one set of package and receiver rules across its tools and devices. It assumes the platform already has, or will provide, a trusted key and a loader that enforces verification.

If a project already uses a secure-update system that meets its needs, changing formats just to use SUF2 may not be worthwhile. SUF2 is also not a complete bootloader or recovery solution.

## What SUF2 adds

A SUF2 package carries one signed manifest: a short description of the firmware, including its hash, product identity and intended execution address. The device checks the signature with a key it already trusts, then compares the installed firmware with the signed hash before letting it boot.

That check happens again before every application start.

Signing is always required. In the revised draft, encryption is chosen per block: a producer can encrypt none, firmware only, all blocks including the manifest, or a selected mixture. Each encrypted block has its own AES-256-GCM nonce and tag, so it can be decrypted on its own. Installed firmware and the retained signed manifest are plaintext. A plaintext transport manifest exposes its hash, which can confirm a known or guessed image; encrypting it hides those bytes but not the clear transport headers.

The receiver rules also cover blocks arriving out of order or more than once, and unrelated blocks mixed into a transfer.

## What your bootloader chooses

SUF2 makes several designs possible without requiring any one of them. Your bootloader decides:

- **When to process blocks.** Buffer the whole package and validate it before touching application flash, stage encrypted blocks for later, or process chunks as they arrive while keeping the candidate non-bootable until the final checks pass.
- **Where to store the image.** Use plaintext staging, an inactive application slot or destructive recovery. Destructive recovery saves storage but can lose the old application after a failed transfer, so recovery must not depend on that application.
- **Which encryption choices are accepted.** Accept any mixture, require encrypted firmware with either manifest mode, require every block encrypted, or accept only signed-only packages on a device with no AES key. This is a protected device policy setting; a producer's choice cannot change it.

See the [design guidelines](implementers/design-guidelines.md#2-receive-verify-then-commit) for the trade-offs.

## Why use UF2?

UF2 uses 512-byte blocks and is familiar in microcontroller workflows, including copying a file to a device that presents itself as a drive. Keeping that block format means existing UF2-oriented workflows can be retained, while SUF2 defines what a compatible device must verify.

SUF2 is aimed primarily at USB firmware updates. It favors a simple format and an easy update workflow over maximum payload efficiency. Carrying 256 image bytes in each 512-byte block gives overhead comparable to common 256-byte-payload UF2 packages; UF2 also permits other payload sizes. This is a deliberate trade-off, not a requirement to use USB: other transports can carry the blocks, but their bandwidth and storage costs need separate consideration.

Two constraints shape the receiver rules:

- **The file may not arrive in image order.** During a USB mass-storage copy, host filesystem writes can deliver UF2 sectors in any order, repeat them, or mix them with unrelated sectors. The manifest may arrive last. SUF2 therefore does not rely on ascending block order or manifest-first delivery; this is about sector-write order, not USB packet reordering.
- **Small, low-cost MCUs may not have room to cache an image.** Independent chunks let a receiver process arriving blocks into permitted candidate storage without retaining the complete package in RAM. It still needs bounded working buffers, completeness and duplicate tracking, safe flash handling and final image verification. The [resource examples](implementers/design-guidelines.md#9-resource-planning) show the remaining costs.

Image blocks keep UF2's address convention: `targetAddr` identifies where their plaintext belongs in the image's execution address space, whether the chunk is encrypted or not. Block 0 is different: its address is zero, and the bootloader chooses where to keep the manifest. A receiver may write image bytes at validated addresses or map them to staging or an inactive slot.

The addresses follow UF2, but the payload is SUF2-specific whether plaintext or encrypted. An ordinary UF2 loader cannot simply write that payload as firmware. A SUF2-aware receiver must extract the image bytes and perform the required checks. The `not main flash` flag tells legacy loaders to skip these blocks, but is not a compatibility guarantee.

## How SUF2 relates to other projects

These projects solve related but different parts of firmware delivery and boot security. They are examples, not a ranking, and their capabilities depend on platform and configuration.

| Project | What it provides | How it relates to SUF2 |
| --- | --- | --- |
| [UF2](https://github.com/microsoft/uf2) | The block format and file-based update workflow. | SUF2 uses UF2 blocks and adds a signed package format and receiver rules. |
| [TinyUF2](https://github.com/adafruit/tinyuf2) | UF2 bootloader workflows for supported microcontrollers. | TinyUF2 addresses the device-side UF2 workflow. A device would need SUF2-aware verification to accept SUF2 packages securely. |
| [MCUboot](https://github.com/mcu-tools/mcuboot) | A secure-boot and update framework with its own image format and host tools. | MCUboot defines an image format within its boot/update framework; SUF2 defines how authenticated firmware is packaged and received over UF2. |
| [wolfBoot](https://github.com/wolfSSL/wolfBoot) | A secure-boot and firmware-update solution for supported platforms. | wolfBoot supplies a bootloader and update framework; SUF2 defines the UF2 package and required checks, leaving bootloader implementation and recovery to the platform. |
| [Raspberry Pi Pico encrypted-bootloader example](https://github.com/raspberrypi/pico-examples/tree/master/bootloaders/encrypted) | A signed and encrypted UF2 example for RP2350 using the chip's ROM secure-boot facilities. | It demonstrates a platform-specific approach. SUF2 aims to describe a package profile that can be used across platforms, with boot enforcement still supplied by each platform. |

## Why a fixed manifest?

SUF2 uses a dedicated manifest rather than wrapping an existing signed-image format such as MCUboot's. That keeps the format small and fixed, at the cost of dedicated tooling rather than reuse of an existing image ecosystem.

The manifest occupies one block. Image blocks carry 256 bytes each, so a large package is about twice the image size. This chunk size simplifies offsets and alignment with common flash programming pages; UF2 does not require it.

Encryption settings live in each block's transport header, not the signed manifest. That way the same signed image can be sent with a different provisioned AES key or different encryption coverage, and each device's policy decides what it accepts. Signing authorization is unchanged, but encrypted manifests and mixed blocks require revised transport processing; they are not compatible with the existing receiver prototypes. The [specification](spec/suf2-specification.md#3-uf2-transport-profile) gives the exact layout.

## Limits

- Encryption protects only selected block content in transit, not while stored on the device. The shared AES-key lifetime invocation budget still applies, including manifest encryptions.
- A valid signature does not prevent replay of an older signed image. v0.1 has no anti-rollback counter.
- Package authentication is not the same as secure boot. The platform must protect the loader and trusted key, enforce its own policy, and ensure the bytes checked are the bytes that run.
- UF2 and transport metadata remain visible, including addresses, useful lengths, block count and package/AES-key identifiers. The manifest is visible only when sent plaintext.
- Interrupted reception requires the whole package to be sent again. A bootloader may recover an interrupted installation from a complete stored candidate, but must re-authenticate it first.

## Project status

SUF2 is a design-stage proposal, not a reviewed or hardware-validated product. For prototype compatibility, see [specification section 13](spec/suf2-specification.md#13-open-items). The [documentation index](README.md) gives the reading order.

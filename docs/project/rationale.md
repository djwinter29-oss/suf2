# Why SUF2?

UF2 makes firmware easy to copy onto many microcontrollers, often by dragging a file onto a device that appears as a USB drive. A project may want to keep that update process while ensuring that only firmware approved by its maker can run. SUF2 is a draft UF2-derived format for adding that check.

## When SUF2 may fit

SUF2 may suit a project that wants to keep a UF2-style file-copy workflow and share one set of package and receiver rules across its tools and devices. It assumes the platform already has, or will provide, a trusted key and a loader that enforces verification.

If a project already uses a secure-update system that meets its needs, changing formats just to use SUF2 may not be worthwhile. SUF2 is also not a complete bootloader or recovery solution.

## What SUF2 adds

At a high level, a signed manifest authorizes the image identity, target and address regions. A receiver verifies the package and installed image before every boot. Signing is mandatory; optional encryption protects selected blocks in transit. Exact format and receiver requirements belong to the [specification](../spec/suf2-specification.md); current prototype support is tracked in [implementation status](../project/implementation-status.md).

## What your bootloader chooses

SUF2 makes several designs possible without requiring any one of them. Your bootloader decides:

- **When to process blocks.** Buffer the whole package and validate it before touching application flash, stage encrypted blocks for later, or process chunks as they arrive while keeping the candidate non-bootable until the final checks pass.
- **Where to store the image.** Use plaintext staging, an inactive application slot or destructive recovery. Destructive recovery saves storage but can lose the old application after a failed transfer, so recovery must not depend on that application.
- **Which encryption choices are accepted.** Accept any mixture, require encrypted firmware with either manifest mode, require every block encrypted, or accept only signed-only packages on a device with no AES key. This is a protected device policy setting; a producer's choice cannot change it.

See the [design guidelines](../implementers/design-guidelines.md#2-receive-verify-then-commit) for the trade-offs.

## Why use UF2?

UF2 is familiar in microcontroller workflows, especially file-copy updates. SUF2 keeps a UF2-derived block layout but uses distinct framing, so ordinary UF2 tools cannot parse or securely install it; a SUF2-aware receiver is required.

The format favors a simple, transport-neutral workflow over maximum payload efficiency. Its block-oriented design accommodates arbitrary arrival order and constrained receivers, at the cost of metadata and storage bookkeeping. USB file-copy updates may make retrying easier when a person is present, but that does not authorize firmware or remove the need for an independent recovery path. The [specification](../spec/suf2-specification.md) defines the format trade-offs and receiver rules.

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

SUF2 defines its own signed region manifest rather than wrapping an existing image format. This keeps package authorization independent of a particular bootloader ecosystem, but requires SUF2-specific tooling and integration.

The manifest binds identity and authorized image regions; transport details and receiver bookkeeping support its delivery without replacing that authorization. Bounded storage, exact coverage, duplicate handling and encryption policy are receiver responsibilities defined in the [specification](../spec/suf2-specification.md). The signed `security_version` does not itself enforce rollback protection; see the [security design](../security/security-design.md).

## Limits

- A valid signature does not prevent replay of an older signed image. SUF2 defines no anti-rollback enforcement or protected counter management.
- Package authentication is not secure boot: the platform must protect the loader and trusted key, enforce policy, and ensure the checked bytes are the bytes that run.
- Transport metadata remains visible, and interrupted reception generally requires retransmitting the package. Sparse regions do not authorize writes or execution outside explicitly permitted ranges.
- Encryption, storage confidentiality and platform responsibilities have further limits described in the [security design](../security/security-design.md).

For current implementation compatibility, evidence and release availability,
see [implementation status](./implementation-status.md).

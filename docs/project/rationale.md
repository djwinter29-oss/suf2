# Why SUF2?

UF2 makes firmware easy to copy onto many microcontrollers, often by dragging a file onto a device that appears as a
USB drive. SUF2 lets a project keep that familiar update flow while checking that updates are signed by a trusted key
and meet each device's local policy. SUF2 is a UF2-derived format for projects that want this approach.

## When SUF2 may fit

SUF2 may suit a project that wants to keep a UF2-style file-copy workflow and share one set of package and receiver
rules across its tools and devices. It assumes the platform already has, or will provide, a trusted key and a loader
that enforces verification.

If a project already uses a secure-update system that meets its needs, changing formats just to use SUF2 may not be
worthwhile. SUF2 is also not a complete bootloader or recovery solution.

## What SUF2 adds

At a high level, a signed manifest describes the firmware, its target and the image regions. The receiver checks the
package against local policy and verifies the image before making the update eligible. The bootloader checks the
installed image and saved manifest before each boot. Signing is mandatory; optional encryption protects selected
package content in transit.

See the [specification](../spec/suf2-specification.md) for exact format and receiver requirements, and [support and
validation](../project/support-and-validation.md) for current prototype support.

## What your bootloader chooses

SUF2 leaves these implementation choices to your bootloader:

- **How to receive blocks.** Buffer and validate the package before writing, stage encrypted blocks before processing
  them, or write provisional chunks as they arrive. In every case, do not allow the new image to boot until all checks
  pass.
- **Where to store the image.** Use unencrypted temporary storage, a second application slot or overwrite the active
  slot. Overwriting saves storage but can destroy the old application after an interruption, so recovery must be
  available independently.
- **Which encryption to require.** Your device can accept any mix of encrypted and unencrypted blocks, require the
  firmware image to be encrypted, require every block to be encrypted, or accept signed packages with no encryption.
  It can choose separately whether to require encryption for the manifest. These are local settings; a package cannot
  loosen them.

See the [design guidelines](../implementers/design-guidelines.md#2-choose-a-processing-and-storage-strategy) for the
trade-offs.

## Why use UF2?

UF2 is familiar in microcontroller workflows, especially file-copy updates. SUF2 keeps its block layout and file-copy
workflow but uses its own framing. Standard UF2 tools are not SUF2-aware and cannot perform the required authorization
and image checks; use a SUF2-aware receiver.

SUF2 supports different ways to deliver updates rather than optimizing for the smallest package. Blocks can arrive in
any order, but the receiver must keep extra metadata and track what it has received. The file-copy workflow can make
retries easier for someone carrying out the update, but it does not authorize firmware or replace an independent
recovery path. The [specification](../spec/suf2-specification.md) describes the format trade-offs and receiver rules.

## How SUF2 relates to other projects

These projects solve related but different parts of firmware delivery and boot security. They are examples, not a
ranking, and their capabilities depend on platform and configuration.

| Project | What it provides | How it relates to SUF2 |
| --- | --- | --- |
| [UF2](https://github.com/microsoft/uf2) | A block format and file-based update workflow. | SUF2 keeps the familiar workflow and adds package authentication and receiver checks. |
| [TinyUF2](https://github.com/adafruit/tinyuf2) | UF2 bootloader workflows for supported microcontrollers. | A device using TinyUF2 needs SUF2-aware verification to accept SUF2 packages securely. |
| [MCUboot](https://github.com/mcu-tools/mcuboot) | A secure-boot and update framework with its own image format and host tools. | MCUboot integrates its format with a boot and update framework. SUF2 defines the package and checks, but leaves bootloader integration and recovery to the platform. |
| [wolfBoot](https://github.com/wolfSSL/wolfBoot) | A secure-boot and firmware-update solution for supported platforms. | wolfBoot supplies a bootloader and update framework. SUF2 specifies a UF2-derived package and receiver checks, not a bootloader or recovery implementation. |
| [Raspberry Pi Pico encrypted-bootloader example](https://github.com/raspberrypi/pico-examples/tree/master/bootloaders/encrypted) | A signed and encrypted UF2 example for RP2350 using the chip's ROM secure-boot facilities. | This is a platform-specific approach. SUF2 is designed for use across platforms, but each platform still has to provide trusted boot enforcement. |

## Why a separate manifest?

SUF2 uses its own signed manifest instead of wrapping a bootloader-specific image format. That keeps package
authorization independent of any one bootloader ecosystem, but means projects need SUF2-specific tools and receiver
integration. The [specification](../spec/suf2-specification.md) describes the required checks; the [security
design](../security/security-design.md) explains their security limits.

## Limits

- A valid signature does not prevent replay of an older signed image. SUF2 defines no anti-rollback enforcement or
  protected counter management.
- Package authentication is not secure boot: the platform must protect the loader and trusted key, enforce policy, and
  ensure the checked bytes are the bytes that run.
- Transport metadata remains visible, and interrupted reception generally requires retransmitting the package. A
  package authorizes only the image regions named in its signed manifest; gaps are not authorized.
- Encryption, storage confidentiality and platform responsibilities have further limits described in the [security
  design](../security/security-design.md).

For current implementation compatibility, evidence and release availability,
see [support and validation](./support-and-validation.md).

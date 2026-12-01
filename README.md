# SUF2 (Secured UF2)

[![Main checks](https://github.com/djwinter29-oss/suf2/actions/workflows/pr-check.yml/badge.svg?branch=main&event=push)](https://github.com/djwinter29-oss/suf2/actions/workflows/pr-check.yml?query=branch%3Amain)
[![Release workflow](https://github.com/djwinter29-oss/suf2/actions/workflows/release.yml/badge.svg)](https://github.com/djwinter29-oss/suf2/actions/workflows/release.yml)
[![License: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)

**Quick links:** [Package firmware](#try-it) · [Download demo firmware](#try-the-bootloader-demos) · [Integrate a receiver](#what-you-can-reuse) · [Specification](docs/spec/suf2-specification.md) · [Project status](docs/status.md)

**Keep the UF2 update experience. Add mandatory firmware authentication.**

I love the Pico's firmware update workflow: drag a file onto a drive, and
you're done. But in a world where "trust me, I'm firmware" is not much of a
security policy, I wanted the device to check what it was about to run.

That is why I started SUF2: keep the drag-and-drop simplicity, add mandatory
signatures, and offer optional encryption for selected update content in
transit. Updating firmware should be easy. Earning the device's trust should
take a little more.

## Same file-copy workflow, different trust decision

SUF2 is a UF2-derived firmware package format with mandatory signatures and
optional transit encryption.

```mermaid
flowchart TB
    vendor["Vendor<br/>Protect loader and recovery;<br/>provision keys and provide secure setup"]
    developer["Developer<br/>Build, sign and optionally encrypt"]
    user["User<br/>Enter update mode and copy app.suf2"]
    device["Device<br/>Decrypt if needed; authenticate the update<br/>and verify installed bytes before boot"]
    vendor -.->|Establish device trust| device
    developer -->|Distribute app.suf2| user
    user -->|Copy to SUF2BOOT| device
```

- **Trust is platform-owned:** the vendor must protect the loader and recovery
  path; SUF2 does not provision hardware secure boot. See the
  [platform integration guide](docs/implementers/platform-integration.md).
- **Keep signing keys in protected CI:** provision the receiver with trusted
  public keys; optional encryption also requires its matching master key.
- **Writes are provisional:** the device verifies the installed image on every
  boot. Transit encryption does not protect firmware at rest.

SUF2 keeps UF2's file-copy workflow, not its file format: ordinary UF2 loaders
cannot install it. Provision a SUF2-aware loader first, then copy updates to its
**SUF2BOOT** drive.

## Choose your path

| If you want to… | Start here |
| --- | --- |
| Package firmware in a browser | [Browser dashboard](#browser-dashboard) |
| Use the desktop app or command line | [Desktop app](#desktop-app) · [Command line](#command-line) |
| Install Python tools | [Python setup guide](host/python/README.md) |
| Try a board demo | [Download and build demos](#try-the-bootloader-demos) |
| Integrate SUF2 into a receiver | [Portable library and design guidance](#what-you-can-reuse) |
| Contribute from a checkout | [Source-tree instructions](host/README.md#running-from-the-source-tree) |

### Why build around USB file copying?

Someone with a USB cable can usually retry an update, making simpler recovery
designs practical for some products. But file blocks can arrive out of order,
so SUF2 supports independent block decryption without relaxing image
authentication. See [Why SUF2?](docs/why-suf2.md#why-use-uf2) for the USB,
storage and encryption trade-offs.

## Try it

Python, .NET and the dashboard package images with separate address regions
and optional transit encryption. All accept BIN, HEX
and ELF and produce signed `.suf2` packages; the browser and desktop dashboards
also accept ordinary UF2. Match the product, key, family and address settings to
your receiver; defaults are not interchangeable across boards. See
[project status](docs/status.md) for compatibility and evidence.

All three options process firmware and keys locally without uploading them.
The browser and desktop dashboards do not persist selected keys, but their
page code can read them: trust the tool and its environment. See the
[host signing boundary](docs/security/security-design.md#host-packer-boundary).

| Option | Use |
| --- | --- |
| [Browser dashboard](#browser-dashboard) | Open the hosted page; no installation |
| [Desktop app](#desktop-app) | Download the .NET app and open its dashboard |
| [Command line](#command-line) | Use the downloaded .NET CLI; Python installation instructions below |

### Browser dashboard

Open the [Direct Dashboard on GitHub Pages](https://djwinter29-oss.github.io/suf2/)
to package firmware in your browser, without installing the host tools.

### Desktop app

Download the .NET app for your platform from
[Releases](https://github.com/djwinter29-oss/suf2/releases) and launch it without
arguments to open the same dashboard in a desktop window. See the
[.NET guide](host/dotnet/README.md) for desktop system requirements.

### Command line

The downloaded .NET executable provides the CLI now: run
`./suf2 --cli --help` on Linux/macOS or `.\suf2.exe --cli --help` on Windows.

The Python distribution is published on [PyPI](https://pypi.org/project/suf2/).
Install it in an activated virtual environment:

```sh
python -m pip install suf2
python -m suf2 --help
```

See the [Python guide](host/python/README.md) for installation and the
[CLI guide](docs/cli.md) for packaging commands, signing and encryption
options. Contributors can use the
[source-tree instructions](host/README.md#running-from-the-source-tree).
Publication status is tracked in
[project status](docs/status.md#distribution-and-automation).

## Try the bootloader demos

The demos exist to shorten initial porting and let you test the update flow,
not to supply a ready-to-ship secure bootloader. Follow your board guide for
toolchain setup, wiring, flash segments, initial provisioning and recovery.

**Published firmware demos are signing-only.** Their `blink.suf2` updates are
signed but unencrypted, and their loaders are built without provisioned AES
master keys. This restriction applies to firmware release artifacts, not the
host tools' optional encryption support.

Open the [latest GitHub release](https://github.com/djwinter29-oss/suf2/releases/latest)
and select the firmware archive whose filename ends with the suffix for your
board. Archive filenames include the release version, which changes over time.

| Board | Archive filename suffix | Contents |
| --- | --- | --- |
| RP2040 | `-rp2040.zip` | `rp2040.uf2`, signed `blink.suf2` |
| RP2350 | `-rp2350.zip` | `rp2350.uf2`, signed `blink.suf2` |
| ESP32-S3 | `-esp32s3.zip` | `esp32s3.bin`, signed `blink.suf2` |

The current release assets do not include an STM32H753 firmware archive; use
the [STM32H7 guide](firmware/boards/stm32h7/README.md) to build that demo from
source.

Each archive also includes the matching verification public key, instructions
and licenses. The release packages use a protected release key, not the
publicly known development key used by default source builds. Use the key
from the same archive to verify its package. If GitHub truncates the asset
list, expand **Show all assets**.

Embedding an AES master key in a publicly downloadable plaintext firmware image
would expose that key and defeat confidentiality for updates protected by it.
Do not publish key-bearing firmware or generated secret headers.

For local builds and encrypted-update experiments, follow the
[developer build guide](docs/implementers/building-demos.md). Building locally
does not protect embedded keys from device readout; product integrations need
appropriate platform protection.

| Board | Setup and user guide | Build from the repository root |
| --- | --- | --- |
| RP2040 / Pico | [RP2 guide](firmware/boards/rp2/README.md) | `tools/firmware/build.sh rp2040` |
| RP2350 / Pico 2 | [RP2 guide](firmware/boards/rp2/README.md) | `tools/firmware/build.sh rp2350` |
| STM32H753 / NUCLEO-H753ZI | [STM32H7 guide](firmware/boards/stm32h7/README.md) | `tools/firmware/build.sh stm32h753` |
| ESP32-S3 | [ESP32-S3 guide](firmware/boards/esp32s3/README.md) | `tools/firmware/build.sh esp32s3` |

Default development builds package a signed `blink.suf2` using intentionally
public development keys; builds can disable packaging. Anyone can sign an
update accepted by a loader trusting that public development key, and the
optional public AES key provides no confidentiality. Never use these keys for
a product. Follow the board guide to provision a loader and install blink.
ESP32-S3 uses an experimental native-container profile, not a flat-image
profile; see its guide for details.

The demos illustrate different storage strategies, not a mandatory product
architecture. Adapt them to your flash layout, trusted keys and recovery
policy, then perform your own [hardware validation](firmware/README.md#manual-bootloader-validation).
Current evidence includes host tests and cross-builds, plus limited runtime
testing of the STM32H753 demo on one board: boot verification, pending-commit
recovery, application handoff and return to update mode using the `u` command.
Copying a package through SUF2BOOT and the blue-button entry remain untested.
No demo has had an independent security review.

## What you can reuse

The project has three parts:

1. **Design and specification:** shared package and receiver rules, with
   explicit security assumptions rather than board-specific guarantees.
2. **SUF2 library and host tools:** reusable verification building blocks and
   tools for producing signed firmware packages.
3. **Board demos:** small starting points for quickly porting and testing a
   SUF2-aware bootloader as part of your own secure-boot integration.

The [portable C library](firmware/README.md#the-library) provides block
processing, manifest authentication, image hashing in chunks and optional
virtual FAT16 drive reads. It stays independent of board code and cryptographic
libraries; integrations supply the crypto, key and disk-write ports.

Your bootloader still owns collection, allowed flash ranges, storage,
installation, commit/recovery and the final boot decision. The library is not
a complete bootloader or a hardware root of trust. Start with the
[design guidelines](docs/implementers/design-guidelines.md) and
[platform integration guide](docs/implementers/platform-integration.md).

## Before using this in a product

- **Replace all demo keys.** The signing and AES keys in
  [secret/](secret/README.md) are intentionally public. They provide no product
  authorization or confidentiality.
- **Protect signing and provisioning.** Keep private signing keys out of
  firmware and source control; use a protected signing environment and
  provision the corresponding public verification keys.
- **Establish the platform trust chain.** RP2040 has no hardware secure boot.
  The RP2350, STM32H753 and ESP32-S3 demos do not provision hardware secure
  boot, lock recovery/debug paths, or program OTP/eFuses/option bytes.
- **Do not confuse authentication with confidentiality or freshness.**
  Transit encryption is optional; demo firmware is installed in plaintext.
  Anti-rollback and encryption at rest are outside the profile's design scope.
- **Validate your integration.** Format conformance, safe recovery, platform
  enforcement and independent security review are separate requirements.

For alternatives and trade-offs, see
[how SUF2 relates to other projects](docs/why-suf2.md#how-suf2-relates-to-other-projects).

## Documentation sources of truth

Use these documents as the authoritative source for each topic; other guides
link to them instead of restating their detailed requirements.

| Topic | Primary document |
| --- | --- |
| Motivation and design trade-offs | [Why SUF2?](docs/why-suf2.md) |
| General firmware-update threats and secure-boot trust chain | [Threat model](docs/reference/threat-model.md), [trust chain](docs/reference/trust-chain.md) and [secure-boot lifecycle](docs/reference/secure-boot-lifecycle.md) |
| Exact package format, cryptography and receiver requirements | [Specification](docs/spec/suf2-specification.md) |
| Test fixtures, cases and expected results | [Conformance catalogue](docs/spec/conformance.md) |
| SUF2-specific security rationale and limits | [Security design](docs/security/security-design.md) |
| Receiver design and board integration | [Design guidelines](docs/implementers/design-guidelines.md) and [platform integration](docs/implementers/platform-integration.md) |
| Local demo builds with your own keys and optional encryption | [Developer build guide](docs/implementers/building-demos.md) |
| Shared Python/.NET CLI commands and packaging behavior | [CLI user guide](docs/cli.md) |
| Runtime setup and implementation-specific usage | [Host](host/README.md) and [firmware](firmware/README.md) guides |
| Implementation compatibility, evidence and release availability | [Project status](docs/status.md) |
| Release gates, packaging and publishing setup | [Release guide](docs/deployment/releasing.md) |

The threat model, trust chain and lifecycle are reusable, platform-independent
references. The specification defines requirements; the security design
explains SUF2-specific protections and limits. Neither is evidence that an
implementation meets those requirements.

Contributors: follow this map when updating documentation. Change another
document only when its own explanation, usage or implementation guidance
changes; do not copy wire-format details into every guide.

## License

BSD-3-Clause. See [LICENSE](LICENSE).

# SUF2 (Secured UF2)

[![Main
checks](https://github.com/djwinter29-oss/suf2/actions/workflows/pr-check.yml/badge.svg?branch=main&event=push)](https://github.com/djwinter29-oss/suf2/actions/workflows/pr-check.yml?query=branch%3Amain)
[![Release
workflow](https://github.com/djwinter29-oss/suf2/actions/workflows/release.yml/badge.svg)](https://github.com/djwinter29-oss/suf2/actions/workflows/release.yml)
[![License: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)

**Quick links:** [Releases](https://github.com/djwinter29-oss/suf2/releases) · [PyPI](https://pypi.org/project/suf2/)
· [NuGet](https://www.nuget.org/packages/Suf2.Core) · [Rust crate](https://crates.io/crates/suf2)
· [Dashboard](https://djwinter29-oss.github.io/suf2/) · [Threat
model](docs/security/security-design.md#how-each-threat-is-treated) · [Specification](docs/spec/suf2-specification.md)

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
optional transit encryption. Use the host tools to create signed updates, or
the library and guides to build the device-side receiver that checks them
before they can run.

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
- **Protect signing keys:** keep private keys in a protected signing
  environment; use protected CI for releases. Provision receivers with the
  matching public keys; optional encryption also needs its master key.
- **An update stays untrusted until verified.** The device verifies the
  installed image before every boot. Transit encryption does not protect it
  at rest.

SUF2 keeps UF2's file-copy workflow, not its file format: ordinary UF2 loaders
cannot install it. Provision a SUF2-aware loader first, then copy updates to its
**SUF2BOOT** drive.

## Choose your path

| If you want to… | Start here |
| --- | --- |
| Package firmware in a browser | [Browser dashboard](#browser-dashboard) |
| Use the desktop app or command line | [Desktop app](#desktop-app) · [Pack your first image](host/command-line-guide.md#pack-your-first-image) |
| Install Python tools | [Python setup guide](host/python/README.md) |
| Try a board demo | [Downloads and board guides](#try-the-bootloader-demos) · [Build with your own keys](docs/implementers/building-demos.md) |
| Use the C firmware authentication library | [APIs and integration](firmware/suf2/README.md#apis-and-integration) |
| Use the Rust firmware authentication library | [`suf2` crate guide](firmware-rs/suf2/README.md) · [API documentation](https://docs.rs/suf2) |
| Try the Rust library and board demos | [Rust authentication library guide](firmware-rs/README.md) |
| Run library tests | [Test commands and scope](firmware/suf2/README.md#testing) |
| Design a receiver | [Design guidelines](docs/implementers/design-guidelines.md) · [Platform integration](docs/implementers/platform-integration.md) |
| Plan boot-chain hardening for a board | [Target guide selection](docs/implementers/building-demos.md#7-plan-boot-chain-hardening) |
| Contribute from a checkout | [Source-tree instructions](host/README.md#running-from-the-source-tree) |

### Why build around USB file copying?

Someone with a USB cable can usually retry an update, making simpler recovery
designs practical for some products. But file blocks can arrive out of order,
so SUF2 supports independent block decryption without relaxing image
authentication. See [Why SUF2?](docs/project/rationale.md#why-use-uf2) for the USB,
storage and encryption trade-offs.

## Try it

Use Python, .NET, or the dashboard to turn BIN, HEX, or ELF firmware into
signed `.suf2` files. The browser and desktop dashboards can import ordinary
UF2 too.

For your first package, follow the
[Pack your first image walkthrough](host/command-line-guide.md#pack-your-first-image).

For custom layouts, all three tools support separate address regions and
optional transit encryption. Match the product, key, family, and address
settings to your receiver; defaults differ across boards. See
[support and validation](docs/project/support-and-validation.md) for compatibility details.

All three options process firmware and keys locally without uploading them.
The browser and desktop dashboards do not persist selected keys, but their
page code can read them: trust the tool and its environment. See the
[host signing boundary](docs/security/security-design.md#host-side-signing-boundary).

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
[CLI guide](host/command-line-guide.md) for packaging commands, signing and encryption
options.
Contributors can use the
[source-tree instructions](host/README.md#running-from-the-source-tree).
Publication status is tracked in
[support and validation](docs/project/support-and-validation.md#distribution-and-automation).

## Try the bootloader demos

These demos help with porting and exploring the update flow; they are not
ready-to-ship secure bootloaders. Follow the board guide for setup,
provisioning and recovery.

Open the [latest GitHub release](https://github.com/djwinter29-oss/suf2/releases/latest)
and choose the archive with your board's suffix. The release includes all
listed archives. Expand **Show all assets** if GitHub truncates the list.

| Board / build target | Archive suffix | Guide |
| --- | --- | --- |
| RP2040 / Pico (`rp2040`) | `-rp2040.zip` | [RP2 guide](firmware/boards/rp2/README.md) |
| RP2350 / Pico 2 (`rp2350`) | `-rp2350.zip` | [RP2 guide](firmware/boards/rp2/README.md) |
| STM32H753 / NUCLEO-H753ZI (`stm32h753`) | `-stm32h753.zip` | [STM32H7 guide](firmware/boards/stm32h7/README.md) |
| WeAct Black Pill / STM32F411CEU6 (`blackpill`) | `-blackpill.zip` | [Black Pill guide](firmware/boards/blackpill/README.md) |
| ESP32-S3 (`esp32s3`) | `-esp32s3.zip` | [ESP32-S3 guide](firmware/boards/esp32s3/README.md) |

Each archive contains the board's provisioning image, signed unencrypted
`blink.suf2`, matching public verification key, instructions and licenses.
To build from source, run `tools/firmware/build.sh <target>` from the
repository root; for example, `tools/firmware/build.sh rp2040`. Use the target
shown with each board in the table.

Release loaders have no AES master keys. Never publish firmware or generated
headers containing AES keys: plaintext images expose them.

Release `blink.suf2` images use the release signing key. Its private key is
stored as a GitHub Actions secret in the `firmware-release` environment.
Published loaders trust that key, not the public development key. To sign
updates accepted by your own loader, rebuild it with your public key and sign
packages with the matching private key.

Default local builds use intentionally public development signing and AES
keys. Anyone can sign for loaders trusting the development key, and the public
AES key provides no confidentiality. Never use these keys for a product.

For local builds or encrypted-update experiments, see the
[developer build guide](docs/implementers/building-demos.md). Local builds do
not protect embedded keys from device readout. The ESP32-S3 demo uses an
experimental native-container profile; see its guide. Adapt demos to your
flash layout, trusted keys and recovery policy, and perform your own
[hardware validation](firmware/README.md#manual-bootloader-validation).

## What you can reuse

The project has three parts:

1. **Design and specification:** shared package and receiver rules, with
   explicit security assumptions rather than board-specific guarantees.
2. **SUF2 library and host tools:** reusable verification building blocks and
   tools for producing signed firmware packages. The library comes as a portable
   C implementation and a Rust one.
3. **Board demos:** small starting points for quickly porting and testing a
   SUF2-aware bootloader as part of your own secure-boot integration.

The [C firmware authentication library](firmware/suf2/README.md#apis-and-integration) provides block
processing, manifest authentication, image hashing in chunks and optional
virtual FAT16 drive reads. It stays independent of board code and cryptographic
libraries; integrations supply the crypto, key and disk-write ports.

The [Rust firmware authentication library](firmware-rs/README.md) mirrors the C library's
API, limits and result codes as a second, independent implementation. It is
`no_std` and heap-free, passes the shared test vectors on a host, and has Rust
board demos for the RP2040, RP2350, STM32H753, Black Pill and ESP32-S3. Some of
those demos have functional hardware tests and the rest are build-verified; the
[board demo status](firmware-rs/boards/README.md) lists which. Nothing has had an
independent review, so don't treat the Rust code as a production bootloader.

Your bootloader still owns collection, allowed flash ranges, storage,
installation, commit/recovery and the final boot decision. The library is not
a complete bootloader or a hardware root of trust. Start with the
[design guidelines](docs/implementers/design-guidelines.md) and
[platform integration guide](docs/implementers/platform-integration.md).

## Building on this for a product?

- **Provision product-specific keys.** Do not use the public demo keys listed
  in [secret/](secret/README.md).
- **Protect the platform trust chain.** RP2040 has no hardware secure boot, and
  the demos do not configure hardware security settings or lock recovery/debug
  paths. See the [platform integration guide](docs/implementers/platform-integration.md)
  and the [boot-chain hardening guides](docs/implementers/building-demos.md#7-plan-boot-chain-hardening).
  The STM32 guides describe a per-device example, not a fleet design, so a
  product also needs its own key management plan.
- **Plan for the limits.** Transit encryption is optional, demo firmware is
  plaintext, and anti-rollback and encryption at rest are outside the design.
  Validate conformance, recovery, and platform enforcement separately, and
  arrange an independent security review.

For alternatives and trade-offs, see
[how SUF2 relates to other projects](docs/project/rationale.md#how-suf2-relates-to-other-projects).

## Documentation

Use the [documentation index](docs/README.md) to choose a reading path and
find the authoritative document for each topic. Contributors should update
the document that owns changed behavior or guidance, and link to it rather
than copying detailed requirements into other guides.

## License

BSD-3-Clause. See [LICENSE](LICENSE).

# SUF2 (Secured UF2)

[![Main checks](https://github.com/djwinter29-oss/suf2/actions/workflows/pr-check.yml/badge.svg?branch=main&event=push)](https://github.com/djwinter29-oss/suf2/actions/workflows/pr-check.yml?query=branch%3Amain)
[![Release workflow](https://github.com/djwinter29-oss/suf2/actions/workflows/release.yml/badge.svg)](https://github.com/djwinter29-oss/suf2/actions/workflows/release.yml)
[![License: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)

**Quick links:** [Releases](https://github.com/djwinter29-oss/suf2/releases) · [Hardware setup](#try-the-bootloader-demos) · [Direct Dashboard](https://djwinter29-oss.github.io/suf2/) · [PyPI package](https://pypi.org/project/suf2-host/) · [Documentation](docs/README.md)

**Keep the UF2 update experience. Add mandatory firmware authentication.**

SUF2 is a [UF2](https://github.com/microsoft/uf2)-derived firmware package format
for projects that want signed updates without replacing the familiar
drag-and-drop experience. Your build or release process creates the signed
package; your users still enter update mode and copy a file to the device.
They do not need a signing key or a signing tool.

> **Status: draft design with prototype tools and firmware.** No independent
> security review, complete conformance or hardware validation is claimed.
> The demos are for development and porting experiments, not protecting real
> products. Check [implementation status](docs/status.md) before choosing tools.

Release downloads, the hosted dashboard and the PyPI package are not yet
published. The links above are their publication destinations; use the
source-based instructions below for now.

## Same file-copy workflow, different trust decision

```text
Developer: build firmware -> package and sign -> distribute app.suf2
User:      enter update mode -> copy app.suf2 -> device verifies, installs and restarts
```

Signing moves into the build/release process, not into the user's update steps.
A SUF2-aware bootloader checks that the package is authorized for the device
and that the installed bytes match it before allowing the application to run.
The signed authorization is retained so the image can be checked again on
every boot. Optional encryption protects update content in transit.

**The workflow stays UF2-like; the file format and receiver are different.**
SUF2 is not a standard UF2 file and cannot be installed by an ordinary UF2
bootloader. You first provision a SUF2-aware loader using your board's normal
method; subsequent application updates use its **SUF2BOOT** drive.

## Why the specification, threat model and trust chain matter

Adding a signature to a file is not enough to establish secure boot. The
receiver must know exactly what was signed, which device policy to enforce,
and what happens after an interrupted update. The platform must also protect
the code and keys that make those decisions.

The project separates these questions so you can review the design before
porting code:

| Start here | Question it answers |
| --- | --- |
| [Why SUF2?](docs/why-suf2.md) | Why keep a UF2-style workflow, and what trade-offs does that introduce? |
| [Threat model](docs/reference/threat-model.md) | What can go wrong with update input, delivery, signing, recovery or device access? |
| [Trust chain](docs/reference/trust-chain.md) | Which stages, keys and policies must the platform protect from reset to application handoff? |
| [Specification](docs/spec/suf2-specification.md) | What must a compatible package contain, and what checks must a receiver enforce? |
| [Security design](docs/security/security-design.md) | How does SUF2 address those threats, and what remains a platform responsibility? |

The threat model and trust chain are reusable, platform-independent references.
The specification owns the exact format; the security design explains
SUF2-specific protections and limits. These documents describe requirements and
design intent, not proof that an implementation meets them.
See the [documentation index](docs/README.md) for the reading order.

## What you can reuse

The project has three layers, in priority order:

1. **Design and specification:** shared package and receiver rules, with
   explicit security assumptions rather than board-specific guarantees.
2. **SUF2 library and host tools:** reusable verification building blocks and
   tools for producing signed firmware packages.
3. **Board demos:** small starting points for quickly porting and testing a
   SUF2-aware bootloader as part of your own secure-boot integration.

The [portable C library](firmware/README.md#the-library) provides block
processing, manifest authentication, incremental region hashing and optional
virtual FAT16 drive reads. It stays independent of board code and cryptographic
libraries; integrations supply the crypto, key and disk-write ports.

Your bootloader still owns collection, allowed flash ranges, storage,
installation, commit/recovery and the final boot decision. The library is not
a complete bootloader or a hardware root of trust. Start with the
[design guidelines](docs/implementers/design-guidelines.md) and
[platform integration guide](docs/implementers/platform-integration.md).

## Build and CI integration

The [Python CLI](host/python/README.md) and [.NET CLI](host/dotnet/README.md)
are intended for post-build commands, local scripts and CI pipelines. The
integration model is straightforward: build the firmware, sign/package it in
a protected environment, then publish the resulting `.suf2` as the update
artifact. Once the packer and device use a matching supported profile, users
receive the same file-copy experience regardless of how the package was built.

**Current compatibility matters:** Python, .NET and the dashboard now target
the current draft profile, including sparse regions and optional transit
encryption. Configure matching product, key, family and address policy; older
experimental packages remain incompatible. See
[prototype support](docs/status.md).

| Tool | Use today |
| --- | --- |
| [Direct Dashboard](host/direct/README.md) | Local browser packing with the current draft profile and optional transit encryption |
| [.NET desktop app](host/dotnet/README.md) | Embeds the dashboard, targeting the same profile as the independent CLI |
| [Python CLI](host/python/README.md) | Current-profile packaging for build scripts and CI, with optional transit encryption |
| [.NET CLI](host/dotnet/README.md) | Current-profile packaging for build scripts and CI, with optional transit encryption |
| [Reference Python producer](tools/firmware/suf2_region_pack.py) | Current-profile packaging used by the firmware build scripts and tests |

For a source-tree example of automated packaging that matches the current
firmware, use the board build scripts below. They build blink and invoke the
reference producer automatically. No manual signing step is needed when
exercising the demo with its public test keys.

For your own post-build packaging:

```sh
tools/host/run_python.sh pack --input firmware.bin --output firmware.suf2 \
  --key /path/to/signing-private.pem --product EXAMPLE \
  --key-id 1 --family 0x12345678 --base 0x08000000
```

Use your receiver's provisioned product, key ID, family and image address, not
the illustrative values above.

## Try the dashboard

Run the browser dashboard locally from the repository root:

```sh
tools/host/run_dashboard.sh
```

Or open the .NET desktop dashboard:

```sh
tools/host/run_dotnet.sh
```

The dashboard accepts BIN, HEX, ELF and ordinary UF2 input and downloads a
signed `.suf2` package. Set its product, target and key configuration to match
your receiver; defaults are not interchangeable across boards.
Firmware and keys are processed locally, not uploaded or persisted.
The page code can still access any selected key, so trust the exact page and
browser environment. See the [host signing boundary](docs/security/security-design.md#host-packer-boundary).

## Try the bootloader demos

The demos exist to shorten initial porting and let you test the update flow,
not to supply a ready-to-ship secure bootloader. Follow your board guide for
toolchain setup, wiring, flash segments, initial provisioning and recovery:

| Board | Setup and user guide | Build from the repository root |
| --- | --- | --- |
| RP2040 / Pico | [RP2 guide](firmware/boards/rp2/README.md) | `tools/firmware/build.sh rp2040` |
| RP2350 / Pico 2 | [RP2 guide](firmware/boards/rp2/README.md) | `tools/firmware/build.sh rp2350` |
| ESP32-S3 | [ESP32-S3 guide](firmware/boards/esp32s3/README.md) | `tools/firmware/build.sh esp32s3` |

Each build produces a loader/provisioning image and a signed `blink.suf2`.
Install the loader as described in the board guide, then copy `blink.suf2`
to **SUF2BOOT**. Blink includes a command to return to update mode.
ESP32-S3 uses an experimental native-container profile; follow its guide rather
than treating its firmware BIN as a flat RP2 image.

The demos illustrate different storage strategies, not a mandatory product
architecture. Adapt them to your flash layout, trusted keys and recovery
policy, then perform your own [hardware validation](firmware/README.md#manual-bootloader-validation).
Current evidence consists of host tests and cross-builds, not board runtime
or independent security validation.

## Before using this in a product

- **Replace all demo keys.** The signing and AES keys in
  [secret/](secret/README.md) are intentionally public. They provide no product
  authorization or confidentiality.
- **Protect signing and provisioning.** Keep private signing keys out of
  firmware and source control; use a protected signing environment and
  provision the corresponding public verification keys.
- **Establish the platform trust chain.** RP2040 has no hardware secure boot.
  The RP2350 and ESP32-S3 demos do not provision hardware secure boot, lock
  recovery/debug paths, or program OTP/eFuses.
- **Do not confuse authentication with confidentiality or freshness.**
  Transit encryption is optional; demo firmware is installed in plaintext.
  Anti-rollback and encryption at rest are outside the v0.1 design scope.
- **Validate your integration.** Format conformance, safe recovery, platform
  enforcement and independent security review are separate requirements.

For alternatives and trade-offs, see
[how SUF2 relates to other projects](docs/why-suf2.md#how-suf2-relates-to-other-projects).

## License

BSD-3-Clause. See [LICENSE](LICENSE).

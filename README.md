# SUF2 (Secured UF2)

[![Main checks](https://github.com/djwinter29-oss/suf2/actions/workflows/pr-check.yml/badge.svg?branch=main&event=push)](https://github.com/djwinter29-oss/suf2/actions/workflows/pr-check.yml?query=branch%3Amain)
[![Release workflow](https://github.com/djwinter29-oss/suf2/actions/workflows/release.yml/badge.svg)](https://github.com/djwinter29-oss/suf2/actions/workflows/release.yml)
[![License: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)

**Quick links:** [Releases](https://github.com/djwinter29-oss/suf2/releases) · [Specification](docs/spec/suf2-specification.md) · [Project status](docs/status.md) · [Hardware setup](#try-the-bootloader-demos) · [Direct Dashboard](https://djwinter29-oss.github.io/suf2/) · [PyPI package](https://pypi.org/project/suf2/)

**Keep the UF2 update experience. Add mandatory firmware authentication.**

I love the Pico's firmware update workflow: drag a file onto a drive, and
you're done. But in a world where "trust me, I'm firmware" is not much of a
security policy, I wanted the device to check what it was about to run.

That is why I started SUF2: keep the drag-and-drop simplicity, add mandatory
signatures, and offer optional encryption for selected update content in
transit. Updating firmware should be easy. Earning the device's trust should
take a little more.

## Same file-copy workflow, different trust decision

```mermaid
flowchart TB
    subgraph vendor["Vendor: establish the device's trust"]
        protect["Protect the SUF2-aware loader,<br/>recovery path and trust anchors"]
        provision["Provision verification keys and policy;<br/>decryption master keys if needed"]
        guide["Provide a secure initial setup<br/>and recovery procedure"]
        protect --> provision --> guide
    end
    subgraph developer["Developer: release firmware"]
        build["Build firmware"] --> sign["Package and sign<br/>in a protected environment"]
        sign --> encrypt["Optionally encrypt selected blocks<br/>with a fresh package salt"]
        encrypt --> distribute["Distribute app.suf2"]
    end
    subgraph user["User: update by file copy"]
        setup["Complete the vendor's initial setup"]
        update["Enter update mode"] --> copy["Copy app.suf2 to SUF2BOOT"]
        setup --> update
    end
    subgraph device["Device: enforce trust"]
        receive["If encrypted, authenticate and decrypt;<br/>reject modes the device does not allow"]
        verify["Verify authorization,<br/>coverage and image digests"]
        install["Finish installation, verify installed bytes,<br/>then commit and restart"]
        boot["Verify retained manifest and image<br/>before every application boot"]
        receive -->|Pass| verify
        verify -->|Pass| install --> boot
        verify -->|Fail| reject["Reject candidate;<br/>keep trusted recovery available"]
        receive -->|Fail| reject
    end
    guide --> setup
    distribute --> copy
    copy --> receive
```

- **Vendor:** protect the loader and recovery path, and provision trusted keys
  and device policy at the factory or through a secure setup procedure.
  SUF2 does not provision hardware secure boot; see the
  [platform integration guide](docs/implementers/platform-integration.md).
- **Developer:** automate mandatory signing and optional transit encryption
  with the host tools in GitHub Actions, GitLab CI/CD or another protected build
  pipeline. Keep signing private keys out of devices and source control;
  encryption requires a matching master key provisioned on the receiver.
- **User and device:** users copy the package without signing tools. The device
  verifies it before boot eligibility and again on every boot. Earlier writes
  remain provisional; transit encryption does not provide encryption at rest.

**The workflow stays UF2-like; the file format and receiver are different.**
SUF2 is not a standard UF2 file and cannot be installed by an ordinary UF2
bootloader. You first provision a SUF2-aware loader using your board's normal
method; subsequent application updates use its **SUF2BOOT** drive.

### Why build around USB file copying?

Someone with a USB cable can usually retry an update, making simpler recovery
designs practical for some products. But file blocks can arrive out of order,
so SUF2 supports independent block decryption without relaxing image
authentication. See [Why SUF2?](docs/why-suf2.md#why-use-uf2) for the USB,
storage and encryption trade-offs.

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

## Try it

Python, .NET and the dashboard implement the current region-table profile,
including sparse regions and optional transit encryption. All accept BIN, HEX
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
| Browser dashboard | Open the hosted page; no installation |
| Desktop app | Download the .NET app and open its dashboard |
| Command line | Install the Python CLI with pip, or use the downloaded .NET CLI |

### 1. Browser dashboard

Open the [Direct Dashboard on GitHub Pages](https://djwinter29-oss.github.io/suf2/)
to package firmware in your browser, without installing the host tools.

### 2. Desktop app

Download the .NET app for your platform from
[Releases](https://github.com/djwinter29-oss/suf2/releases) and launch it without
arguments to open the same dashboard in a desktop window. See the
[.NET guide](host/dotnet/README.md) for desktop system requirements.

### 3. Command line

The [Python CLI](host/python/README.md) and [.NET CLI](host/dotnet/README.md)
are intended for post-build commands, local scripts and CI pipelines. The
integration model is straightforward: build the firmware, sign/package it in
a protected environment, then publish the resulting `.suf2` as the update
artifact. Once the packer and device use a matching supported profile, users
receive the same file-copy experience regardless of how the package was built.

Install the Python CLI from [PyPI](https://pypi.org/project/suf2/) in an
activated virtual environment:

```sh
python -m pip install suf2
python -m suf2 --help
```

The package and command are both named `suf2`. See the
[Python setup guide](host/python/README.md) for virtual-environment setup.
Alternatively, the downloaded .NET executable provides the same CLI:
run `./suf2 --cli --help` on Linux/macOS or `.\suf2.exe --cli --help` on Windows.
See [project status](docs/status.md#distribution-and-automation) for publication
availability and the [host guide](host/README.md#running-from-the-source-tree)
if you want to run from source instead.

For your own post-build packaging:

```sh
python -m suf2 pack --input firmware.bin --output firmware.suf2 \
  --key /path/to/signing-private.pem --product EXAMPLE \
  --key-id 1 --family 0x12345678 --base 0x08000000
```

Use your receiver's provisioned product, key ID, family and image address, not
the illustrative values above.

### Try the bootloader demos

The demos exist to shorten initial porting and let you test the update flow,
not to supply a ready-to-ship secure bootloader. Follow your board guide for
toolchain setup, wiring, flash segments, initial provisioning and recovery:

| Board | Setup and user guide | Build from the repository root |
| --- | --- | --- |
| RP2040 / Pico | [RP2 guide](firmware/boards/rp2/README.md) | `tools/firmware/build.sh rp2040` |
| RP2350 / Pico 2 | [RP2 guide](firmware/boards/rp2/README.md) | `tools/firmware/build.sh rp2350` |
| ESP32-S3 | [ESP32-S3 guide](firmware/boards/esp32s3/README.md) | `tools/firmware/build.sh esp32s3` |

Each build produces a loader/provisioning image and a signed `blink.suf2`.
The build scripts package blink automatically using the public demo keys;
no manual signing step is needed.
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
| Shared Python/.NET CLI commands and packaging behavior | [CLI user guide](host/cli.md) |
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

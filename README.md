# SUF2 (Secured UF2)

[![Main checks](https://github.com/djwinter29-oss/suf2/actions/workflows/pr-check.yml/badge.svg?branch=main&event=push)](https://github.com/djwinter29-oss/suf2/actions/workflows/pr-check.yml?query=branch%3Amain)
[![Release workflow](https://github.com/djwinter29-oss/suf2/actions/workflows/release.yml/badge.svg)](https://github.com/djwinter29-oss/suf2/actions/workflows/release.yml)
[![License: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)

**Packages:** [NuGet](https://www.nuget.org/packages/Suf2.Core) ·
[PyPI](https://pypi.org/project/suf2/) · [crates.io](https://crates.io/crates/suf2)

**Keep the UF2 update experience. Add mandatory firmware authentication.**

SUF2 is a UF2-derived firmware package format with mandatory signatures and
optional encryption for selected content in transit. Use the host tools to
sign firmware, or integrate the C or Rust authentication library into your
own bootloader.

I started SUF2 because I love the Pico's drag-and-drop update workflow, but
"trust me, I'm firmware" isn't much of a security policy.

> **Compatibility:** Ordinary UF2 bootloaders cannot install `.suf2` files.
> The device needs a SUF2-aware receiver first.
>
> **Project status:** The package format is stable. The implementations are
> prototypes, and the board demos are not production bootloaders. Hardware
> evidence is limited, full conformance is not established, and there has
> been no independent security review. See [Support and validation](docs/project/support-and-validation.md).

**Get started:** [Browser dashboard](https://djwinter29-oss.github.io/suf2/) ·
[Desktop & CLI](https://github.com/djwinter29-oss/suf2/releases) ·
[Quick start](#quick-start-without-hardware) · [Libraries](#architecture-and-reusable-components) ·
[Board demos](#try-the-bootloader-demos) ·
[Specification](docs/spec/suf2-specification.md)

## How SUF2 works

The developer signs the firmware. The user copies the package to the
**SUF2BOOT** drive. The receiver treats incoming data as untrusted until
it verifies the complete update against local policy. The vendor must protect
the bootloader and recovery path.

![A signed file moves from the developer to the USB drive. The device authorizes the update and rechecks the installed image on every boot. Platform protection remains the vendor's responsibility.](docs/diagrams/suf2-update-overview.svg)

USB mass storage is the [workflow shown here](docs/project/rationale.md#why-use-uf2),
not a format requirement. The specification defines the package and receiver
checks, not the delivery transport, storage strategy or bootloader architecture.

## Quick start without hardware

All three packers accept BIN, Intel HEX, ELF and
[ordinary main-flash UF2](host/command-line-guide.md#input-conversion-and-address-policy).
Importing UF2 does not make the signed output compatible with a UF2 loader.

| Tool | First step |
| --- | --- |
| [Browser dashboard](https://djwinter29-oss.github.io/suf2/) | Follow the [graphical walkthrough](host/direct/README.md#build-a-package) to create a package without installing Python or .NET. |
| [.NET desktop and CLI](host/dotnet/README.md#use-the-standalone-application) | Launch the downloaded executable without arguments for the native Avalonia builder. For CLI help, run `./suf2 --cli --help` or `.\suf2.exe --cli --help` on Windows. |
| [Python CLI](host/python/README.md#install) | Install [suf2 from PyPI](https://pypi.org/project/suf2/) in a Python 3.10+ virtual environment. |

### Create a test package

This example uses the [published Python package](https://pypi.org/project/suf2/).
To test a checkout instead, follow the [source instructions](host/README.md#running-from-the-source-tree).
In a new private directory outside your checkout, activate a fresh Python
virtual environment and run these POSIX shell commands. They create a four-byte test
input and an unencrypted **test-only** signing key. Do not commit the key
or install this dummy image. Use a fresh directory for each run; the
commands do not overwrite existing files.

```sh
python -m pip install suf2
python -c "with open('sample.bin', 'xb') as f: f.write(b'demo')"
python -m suf2 keygen --signing-only --output test-keys
python -m suf2 pack --input sample.bin --output sample.suf2 \
  --key test-keys/signing-private.pem --product EXAMPLE \
  --key-id 1 --family 0x12345678 --base 0x08000000
```

Expect `sample.suf2` with four image bytes in one region. This tests package
creation only, not receiver compatibility, installation or device-side
verification. For real firmware, match
the product, family, trusted key and address ranges to your receiver.
See [Pack your first image](host/command-line-guide.md#pack-your-first-image)
for both CLIs, sparse layouts and encryption options.

## Architecture and reusable components

| Component | What you can reuse |
| --- | --- |
| [Specification](docs/spec/suf2-specification.md) | Implement the format and receiver checks independently of the tools and demos. |
| [Host tools](host/README.md) | The native .NET builder and CLI share [Suf2.Core](https://www.nuget.org/packages/Suf2.Core). Python and the JavaScript dashboard are independent packers. |
| [Portable C library](firmware/suf2/README.md#apis-and-integration) | A heap-free core for block processing, manifest authentication, incremental image hashing and optional virtual FAT16 reads. |
| [Rust library](firmware-rs/suf2/README.md) | A heap-free, dependency-free `no_std` implementation mirroring the C API, limits and result codes. See the [Rust API](https://docs.rs/suf2). |
| [Board demos](firmware/README.md#board-demos) | Study concrete USB, flash, recovery and boot integrations. See also the [Rust board demos](firmware-rs/boards/README.md). |

The stable package format does not guarantee a stable
[C API or binary interface](firmware/suf2/README.md#build-configuration-and-compatibility)
or [Rust crate API](firmware-rs/README.md#compatibility-and-releases).

Both cores rely on platform-supplied cryptography, keys and storage. Crypto
providers may allocate memory even when the core does not. See the
[C resource measurements and limits](firmware/suf2/README.md#resource-evidence-and-remaining-platform-gates)
when planning your memory budget.

Neither library is a complete bootloader. Your integration owns collection,
destination authorization, complete image coverage, installation, commit,
recovery and the final boot decision. Start with the
[receiver design guidelines](docs/implementers/design-guidelines.md).

## Try the bootloader demos

Choose an implementation and board ID in the
[latest release](https://github.com/djwinter29-oss/suf2/releases/latest).

- **C:** `suf2-firmware-v<version>-<board>.zip` — use the C guide in the table.
- **Rust:** `suf2-firmware-rust-v<version>-<board>.zip` — use the [Rust board guide](firmware-rs/boards/README.md).

Before provisioning, read the board guide and compare each download with
its [release checksum](docs/deployment/releasing.md#checksums). Each archive
includes loader files, signed unencrypted `blink.suf2`, a public verification
key, instructions and licenses. **Rust ESP32-S3** also needs the C archive
from the same release for USB recovery.

| Board and C guide | Board ID | Integration notes |
| --- | --- | --- |
| [RP2040 / Pico](firmware/boards/rp2/README.md) | `rp2040` | No hardware secure boot |
| [RP2350 / Pico 2](firmware/boards/rp2/README.md) | `rp2350` | Hardware security provisioning is separate |
| [STM32H753 / NUCLEO-H753ZI](firmware/boards/stm32h7/README.md) | `stm32h753` | Board-specific flash and boot integration |
| [STM32F411 / WeAct Black Pill](firmware/boards/blackpill/README.md) | `blackpill` | Experimental demo |
| [ESP32-S3](firmware/boards/esp32s3/README.md) | `esp32s3` | Experimental native-container profile; use the complete ESP-IDF application BIN |

**Release loaders** trust the release public key, not the development
public key, and contain no AES master keys. To accept your own updates, rebuild
with your public key and sign with the matching private key. See
[signed demo firmware](docs/deployment/signed-demo-firmware.md).

**Default local builds** trust [public development keys](secret/README.md).
Anyone can sign for these loaders; the public AES key provides no
confidentiality. Never ship these loaders or publish binaries or generated
headers containing AES secrets. Follow the [developer build guide](docs/implementers/building-demos.md)
to build with your own keys and test recovery.

## Building on this for a product?

| SUF2 requirements and capabilities | Integrator responsibilities |
| --- | --- |
| Signed firmware authorization | Provision product-specific public keys and enforce target and address policy. |
| Installed-image verification on every boot | Protect the loader, trusted keys and all boot and recovery paths. |
| Optional transit encryption | Manage master keys and protect storage separately. SUF2 does not provide encryption at rest or enforce anti-rollback. |

All packers process firmware and keys locally. The browser page can read
selected keys, so trust the deployed code, browser and extensions. For
releases, protect the signing environment and CI credentials. See the
[host signing boundary](docs/security/security-design.md#host-side-signing-boundary).

The demos do not provision hardware security or lock down debug and recovery
paths. Plan [board hardening](docs/implementers/building-demos.md#7-plan-boot-chain-hardening)
and fleet key management separately. Review the [threat model](docs/security/security-design.md#how-each-threat-is-treated),
[platform integration guidance](docs/implementers/platform-integration.md)
and [alternatives](docs/project/rationale.md#how-suf2-relates-to-other-projects).

## Validation and limitations

[Automated checks](docs/project/support-and-validation.md#automated-checks)
cover host interoperability, portable libraries and board build artifacts.
Check the [CI runs](https://github.com/djwinter29-oss/suf2/actions/workflows/pr-check.yml)
for results on a specific revision.
Building a board image does not exercise installation, recovery or boot.
See [hardware evidence](docs/project/support-and-validation.md#hardware-evidence)
and [dated test records](docs/tests/records/) for the configurations exercised.

The [conformance catalogue](docs/spec/conformance.md) lists intended cases,
not passing results. Validate your own [hardware integration](firmware/README.md#manual-bootloader-validation)
and arrange an independent security review before deployment.

## Documentation and contributing

For documentation changes, use the [documentation index](docs/README.md)
to find and update the guide that owns the topic. For behavior changes,
update the guide, add focused regression tests where applicable and report
which checks you ran. For shared package changes, check interoperability
across the host tools and run the shared vectors against both firmware libraries.

- **Host tools:** [Run from source](host/README.md#running-from-the-source-tree) and [run host checks](host/README.md#checks).
- **Authentication libraries:** [C tests](firmware/suf2/README.md#testing) and [Rust tests](firmware-rs/README.md#testing).
- **Boards:** [C firmware guide](firmware/README.md) and [Rust build instructions](firmware-rs/boards/README.md).

## License

BSD-3-Clause. See [LICENSE](LICENSE).

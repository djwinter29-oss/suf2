# SUF2 (Secured UF2)

> **Status: draft design with prototype host tools and firmware.** RP2040/RP2350 and ESP32-S3 integrations are build/host-validated only, not independently security-reviewed or hardware-validated. Do not use it to protect real products.

SUF2 is a format derived from [UF2](https://github.com/microsoft/uf2) that makes authentication mandatory for firmware updates, with optional encryption of the update in transit.

Draft documents are in [docs/](docs/README.md): threat model, trust chain, specification, design guidelines, conformance catalogue and [why SUF2](docs/why-suf2.md).

The draft authenticates addressed firmware regions with a retained signed
manifest and permits optional per-block transit encryption. A bootloader can
buffer a package, stage it or process chunks as they arrive; every path must
verify the complete candidate and installed image before boot eligibility.

The exact wire contract and
[prototype compatibility status](docs/status.md)
live in the [specification](docs/spec/suf2-specification.md), not this overview.
The dashboard and firmware implement the current draft profile, including
optional transit encryption. Python and .NET CLI packers still emit an earlier
profile that the current firmware rejects. The .NET desktop UI embeds the
dashboard and uses its package implementation. None of these prototypes
establishes full conformance.

## Host tools

[host/](host/README.md) contains Python and .NET command-line packers and a
browser dashboard deployable to GitHub Pages. Each converts BIN, HEX or ELF
firmware into a signed SUF2 package. Browser processing is local; firmware and
keys are not sent to a server. The dashboard also accepts ordinary UF2 input,
infers addresses for HEX/ELF/UF2, and asks for a base only for BIN.
CLI prototypes support signing only; the dashboard
also offers optional package encryption using dedicated master keys and fresh
salts, without claiming encrypted-producer conformance.
The published development signing and AES keys are
documented in [secret/](secret/README.md); they are only for exercising this
repository and must never be used for a product.

The committed signing private key is intentionally public so users can try the
examples; it is not a model for storing product keys. The CLI tools read a key
from the local path you provide. The dashboard defaults to the bundled public
demo signing key; you can instead select your own key, which is not uploaded
or persisted. The page code can access a selected key. For real products,
keep signing keys in a protected signing environment and provision only the
matching public key to firmware. See the
[host signing boundary](docs/security/security-design.md#host-packer-boundary).

## Firmware

[firmware/](firmware/README.md) contains the portable C block-processing,
manifest-authentication and virtual-drive APIs, with RP2040/RP2350 Pico SDK
loaders and an experimental
[ESP32-S3 ESP-IDF integration](firmware/boards/esp32s3/README.md). Crypto and hardware
ports are supplied by each integration. Libraries are git submodules in `firmware/lib`.
The demos own collection, image checks, installation, journals and boot
decisions. They use the library's optional transit decryption with provisioned
master keys; installed firmware remains plaintext.

## Goals, in priority order

1. **Specification.** Define the authenticated package format and receiver checks. The security documents explain the threat model, protection limits and platform trust chain.
2. **Library.** Portable block processing and manifest authentication in C, plus host tooling to build and sign packages. Bootloader orchestration and platform enforcement remain integration responsibilities.
3. **Demo.** A Raspberry Pi Pico (RP2040 first) example so users can try signed updates quickly.

## Design direction (subject to change)

- Authentication is mandatory; encryption protects selected content in transit, not stored firmware.
- The platform enforces safe installation and verifies the retained authorization and installed bytes on every boot.
- Exact fields, algorithms and scope limits belong to the [specification](docs/spec/suf2-specification.md); design reasoning belongs to [Why SUF2?](docs/why-suf2.md).

## Trust boundary

An authenticated file is not an enforced update. Enforcement requires a platform root of trust and a protected bootloader and policy. The generic model is in [trust-chain.md](docs/reference/trust-chain.md); candidate board-specific notes are in [platform-integration.md](docs/implementers/platform-integration.md).

The project aims to provide the specification and reusable verification code. Each platform integration documents its own chain of trust:

- **RP2040:** no hardware secure boot, so the demo gives authenticated updating and tamper detection, not protection against someone with flash or BOOTSEL access.
- **RP2350 and others:** can anchor trust in hardware (e.g. OTP keys). Such configuration is platform-specific and often irreversible, so the demo never automates it.

## Non-goals (v0.1)

Anti-rollback, encryption at rest, a new cryptographic primitive, and a hardware root of trust provided by the library itself.

## Why a UF2-derived format?

[MCUboot](https://github.com/mcu-tools/mcuboot), [wolfBoot](https://github.com/wolfSSL/wolfBoot) and [TinyUF2](https://github.com/adafruit/tinyuf2) address related parts of secure firmware updates. SUF2 focuses on an authenticated package format for a UF2-style workflow. See [Why SUF2?](docs/why-suf2.md) for the motivation, trade-offs and limits.

## License

BSD-3-Clause. See [LICENSE](LICENSE).

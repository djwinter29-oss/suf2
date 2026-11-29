# SUF2 (Secured UF2)

> **Status: draft design with prototype host tools and firmware.** RP2040/RP2350 and ESP32-S3 integrations are build/host-validated only, and nothing is frozen or security-reviewed. Do not use it to protect real products.

SUF2 is a format derived from [UF2](https://github.com/microsoft/uf2) that makes authentication mandatory for firmware updates, with optional encryption of the update in transit.

Draft documents are in [docs/](docs/README.md): threat model, trust chain, specification, design guidelines, conformance catalogue and [why SUF2](docs/why-suf2.md).

The revised draft uses one signed manifest of 160 to 280 bytes, variable image
chunks of 1 to 432 bytes (256 recommended for flash handling), and
transport-only encryption metadata. A bootloader can buffer the whole package,
stage encrypted blocks or process chunks as they arrive, and decides whether
encryption is required. The revised draft allows per-block encryption, including
the manifest, with producer choices of none, firmware only or all blocks.
The bootloader and platform must enforce the required checks.
It permits one to four sparse regions without filling gaps: the signed table
binds region starts, lengths and raw SHA-256 digests, and remains in the manifest
for boot verification. This revision uses image flags 8/9, manifest flags 10/11 and HKDF-derived package
keys with implicit block-number nonces. A fresh 16-byte salt is repeated in
every encrypted block; plaintext blocks carry zero placeholders.
The manifest is fixed at global index zero and images use 1 ... N, with
matching typed flags. Signed familyID must match every collected block and
the protected target on reception and boot. The signed security_version supports separately defined
platform rollback policy, not built-in enforcement. Receivers accept any
1 <= R <= R_max in fixed manifest capacity, cache one package-key derivation
per encrypted session and reject encrypted key ID zero. No current implementation supports it.
The prototypes still use the previous transport contract (flags 0/1 and a
plaintext manifest), with signing-only CLI producers. Dashboard encrypted output
experimentally uses earlier per-block flags 2/3, including encrypted manifests, but is
incompatible with current firmware and lacks the older direct-key construction's
shared AES-key lifetime accounting; it does not implement the new derivation.
Dashboard None preserves current compatibility; see
[specification section 13](docs/spec/suf2-specification.md#13-open-items).

## Host tools

[host/](host/README.md) contains Python and .NET command-line packers and a
browser dashboard deployable to GitHub Pages. Each converts BIN, HEX or ELF
firmware into a signed SUF2 package. Browser processing is local; firmware and
keys are not sent to a server. The dashboard also accepts ordinary UF2 input,
infers addresses for HEX/ELF/UF2, and asks for a base only for BIN.
CLI prototypes support signing only; the dashboard
also offers experimental AES-GCM encryption with random nonces and documented
lifetime-budget limitations, not full encrypted-producer conformance.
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

[firmware/](firmware/README.md) contains the portable C verifier, installer and
virtual drive, with RP2040/RP2350 Pico SDK loaders and an experimental
[ESP32-S3 ESP-IDF integration](firmware/boards/esp32s3/README.md). Crypto and hardware
ports are supplied by each integration. Libraries are git submodules in `firmware/lib`.
The receiver supports optional AES-256-GCM decryption with provisioned keys;
installed firmware remains plaintext.

## Goals, in priority order

1. **Specification.** Define how a SUF2 package uses UF2-derived block headers, flags and family IDs, and what the payload carries (manifest, signature, optional encryption metadata). The spec also states the **threat model** and the **secure design rules**: what SUF2 protects against, what it does not, and which trust chain a platform must provide.
2. **Library.** A portable verifier/receiver in C, plus host tooling to build and sign packages. It exists so integrators don't have to re-develop the security-sensitive parts.
3. **Demo.** A Raspberry Pi Pico (RP2040 first) example so users can try signed updates quickly.

## Design direction (subject to change)

- The draft preserves UF2's 512-byte block layout but uses ASCII `SUF2` as its first magic word. The family ID identifies the target MCU, and the 44-byte payload header carries a package salt instead of a nonce. It is not a standard UF2 file; a SUF2-aware receiver is required. Current prototypes still use the UF2 first magic and earlier 68-byte header.
- Signing and AES key IDs are provisioning-assigned unsigned 32-bit integers in the draft, not key hashes or key material. Current tools and key bundles still use their earlier 16-byte IDs.
- The draft manifest carries a fixed-width 12-byte printable ASCII product name; shorter names are zero-padded and full-width names need no null. Matching is case-sensitive; empty names need explicit acceptance. Timestamp and a 16-byte terminated creator name are signed information only. Current tools still use opaque hexadecimal product IDs.
- Signing is mandatory, using ECDSA P-256 / SHA-256. Optional AES-256-GCM uses HKDF-SHA-256 package keys derived from provisioned master keys and fresh salts, without a shared block-invocation ledger. Salt-reuse and per-derived-key limits still apply. Only established crypto libraries are used.
- Encryption in v0.1 is **transport-only**: the revised design decrypts and authenticates each chunk before candidate writes, then verifies the complete plaintext before boot eligibility. Encryption at rest needs platform support and is deferred.
- The signed manifest, including its region table, is kept with all included regions for verification on every boot. Transport chunk boundaries need not survive installation.
- No anti-rollback in v0.1: an older, correctly signed image is accepted.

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

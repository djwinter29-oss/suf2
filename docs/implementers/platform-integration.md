# SUF2 platform integration notes

These are preliminary notes for applying the generic [secure boot trust-chain requirements](../reference/trust-chain.md) to candidate SUF2 demo platforms. Check each claim against the selected chip documentation, actual device configuration and integration tests.

Use the [responsibility allocation](../security/security-design.md#responsibility-allocation)
to distinguish SUF2 library checks from bootloader integration and hardware
obligations.

For product key management and hardware choices beyond these demo notes, see
the separate [platform security considerations](../security/platform-security-considerations.md)
(initial draft).

Reference integrations are in [firmware/](../../firmware/README.md). They
exercise selected update and boot flows, but do not provision chip security
features. The board demos use the current transport through shared receiver
code, but exercise only selected processing and storage options. Current
transport support alone does not establish full conformance or verified boot;
see the [specification](../spec/suf2-specification.md) for the full contract.

The [support and validation page](../project/support-and-validation.md) owns
compatibility, limitations and evidence. Use the individual board guides for
their storage layouts and update flows; this page does not repeat a
field-by-field migration checklist.

## Current-profile integration requirements

- Define protected write and read policy for every signed region. Preserve
  excluded gaps during erase/program, following the
  [storage and recovery requirements](../spec/suf2-specification.md#83-storage-and-recovery-choices).
- Check exact region coverage during
  [candidate verification](../spec/suf2-specification.md#91-candidate-verification-and-commit).
- Durably associate the signed manifest with its destinations before making
  the image eligible.
- Verify every included region on each boot using the
  [boot verification sequence](../spec/suf2-specification.md#92-boot-verification).
- A package containing device configuration words does not authorize
  programming them. Establish device-specific sequencing, stable readback and
  protection for special regions and boot/security configuration. Do not
  treat unchecked gaps as authorized executable firmware.
- Set protected region limits and fixed manifest capacity from the
  [manifest requirements](../spec/suf2-specification.md#6-manifest) before
  reception. Apply transport and manifest bounds without resizing from input.
- Where the board knows section starts or allowed/exact lengths, enforce those
  constraints with a documented mapping for accepted region counts.
- Before authorization, require the signed familyID to match every collected
  block and the protected target family. Recheck it against protected target
  configuration on every boot. Outer-family filtering alone does not prevent
  signed-only cross-family relabeling. Range, signature, coverage and digest
  checks remain mandatory.

The signed `security_version` field can support a separate platform rollback
policy after signature verification. These demos do not apply a version floor,
maintain or advance protected counter state, or enforce rollback. The
specification defines the signed field, not those platform mechanisms.

## Evidence checklist

For each board and product, record:

- The exact chip and board revision, plus the active boot and security
  configuration. Identify protections that are enabled, disabled or
  unprovisioned.
- How the trust anchor and keys are stored and protected. List the update,
  recovery, debug and alternate boot paths available to the stated attacker.
- The tests, methods and results for installation, interruption or power
  loss, recovery and per-boot verification. Distinguish host checks from tests
  performed on hardware.
- The firmware revision and test setup. Mark behavior that is untested or
  unverified instead of inferring it from a build or code inspection.

## RP2040

- The RP2040 has no ROM secure-boot mechanism. BOOTSEL, SWD and external-flash access can allow replacement of the loader or its trust material.
- A demo can require signed updates and detect changes to an image at boot, provided the loader itself is intact. This does not protect against an attacker who can replace the loader or alter the boot path.
- The loader (`rp2040.uf2`) is installed through stock BOOTSEL. That does not make the loader immutable, and BOOTSEL stays available afterwards.

## RP2350

- ROM secure boot can authenticate a boot image using keys anchored in OTP. That is a platform-level mechanism with a signature scheme separate from SUF2's package signature.
- A SUF2 application still needs a trusted verifier to check the installed
  image on every boot. Protect the trust anchor and boot policy against the
  stated attacker, and keep the checked bytes unchanged until execution.
- Every boot path available to that attacker must provide equivalent
  authorization and integrity guarantees, or be disabled. ROM verification
  alone does not establish these properties.
- OTP programming is irreversible. The demo MUST NOT automate it. Provisioning must be a documented, deliberate process.

## ESP32-S3

- The [ESP-IDF demo](../../firmware/boards/esp32s3/README.md) has a custom
  second-stage bootloader and a separate USB recovery application. Only a
  committed image that passes SUF2 boot verification and native image validation,
  or the trusted recovery application, is made visible to IDF's loader.
  Other factory/test/OTA fallback entries are removed; deep-sleep boot does not
  skip SUF2 verification.
- The full native application BIN, including signed segment headers, is the
  authenticated payload. The manifest base identifies the IROM execution window
  `0x42000000`, not the physical partition offset. This is an experimental native
  container profile requiring specification/conformance review, not a claim of
  flat-image conformance.
- Secure boot and flash encryption are not enabled or provisioned; eFuse burning
  is irreversible and is not automated. ROM download, debugging and external
  flash remain outside the demo's package-authentication guarantee.
- Cross-builds and host package checks do not exercise the ROM crypto port,
  native USB, physical flash writes or reset/power-loss behavior. Those require
  hardware evidence before making a verified-boot claim.

## Other platforms

Other ESP32 variants, STM32 and other candidate platforms need their own evidence against the requirements in [trust-chain.md](../reference/trust-chain.md#2-requirements-for-a-verified-boot-claim). Product-specific configuration matters as much as the chip's available security features.

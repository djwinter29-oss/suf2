# SUF2 platform integration notes

These are preliminary notes for applying the generic [secure boot trust-chain requirements](../reference/trust-chain.md) to candidate SUF2 demo platforms. They are not evidence of a verified-boot claim. Each claim must be checked against the selected chip documentation, actual device configuration and integration tests.

Reference integrations are in [firmware/](../../firmware/README.md). They show the update and boot checks; they do not provision chip security features.

These integrations use the previous contiguous transport draft (flags 0/1, a
plaintext manifest and image-only GCM), not the sparse mapped-image contract in
the [specification](../spec/suf2-specification.md#13-open-items). They use
incremental chunk processing into separate plaintext staging. They verify
the candidate, copy it, verify the installed image and commit last. They do not
demonstrate every processing or storage option permitted by the specification.

No integration currently implements target MCU family IDs in SUF2 packages or signed manifests,
unsigned 32-bit signing/master-key IDs, the 44-byte header with a repeated
package salt, variable image chunks up to 432 bytes, HKDF-derived package keys,
implicit block-number nonces, 12-byte product-name validation,
creation metadata, signed security_version, typed image flags 8/9 and manifest flags 10/11,
manifest zero/images 1 ... N, or the variable-length signed region manifest.
Sparse support needs per-range write/read policy, exact region coverage,
gap-preserving erase/program operations and durable region/image/manifest
commit and verification of every included region on each boot. A package
containing device configuration words is not permission to program them:
special-region sequencing, stable readback and protection of boot/security
configuration must be established for the exact device. Unchecked gaps cannot
be treated as authorized executable firmware.

For the revised profile, each bootloader defines protected 1 <= R_max <= 4
before reception and fixed manifest capacity M_max = 120 + 40 x R_max.
Accept any 1 <= R <= R_max with exact received M = 120 + 40 x R; R_max = 4
needs a 280-byte buffer, while a two-region package uses 200 bytes. Check
manifest index/offset zero, length bounds and M/R consistency without resizing
from input. Where the board knows section starts or allowed/exact lengths,
enforce those additional constraints with a documented mapping for accepted
counts. Require signed familyID to match every collected block and the protected
target family before authorization, then recheck it against protected target
configuration on every boot. Outer-family filtering alone does not prevent
signed-only cross-family relabeling. All range, signature, coverage and digest
checks remain mandatory.

The signed security_version is available for a separately specified platform
rollback policy after signature verification. These demos implement neither
that field nor protected counter state, advancement or rollback enforcement.
The draft does not supply those mechanisms merely by reserving four signed bytes.

## RP2040

- The RP2040 has no ROM secure-boot mechanism. BOOTSEL, SWD and external-flash access can allow replacement of the loader or its trust material.
- A demo can require signed updates and detect changes to an image at boot, provided the loader itself is intact. This does not protect against an attacker who can replace the loader or alter the boot path.
- The loader (`suf2_loader.uf2`) is installed through stock BOOTSEL. That does not make the loader immutable, and BOOTSEL stays available afterwards.

## RP2350

- ROM secure boot can authenticate a boot image using keys anchored in OTP. That is a platform-level mechanism with a signature scheme separate from SUF2's package signature.
- A verified-boot claim for a SUF2 application also depends on a trusted verifier checking the installed image on every boot, protecting the trust anchor and boot policy against the stated attacker, and ensuring every boot path that attacker can reach provides equivalent authorization and integrity guarantees or is disabled. The checked bytes must remain unchanged until execution. ROM verification alone does not establish these properties.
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

# ESP32-S3 boot-chain recommendations

This guide first explains the ESP32-S3 security architecture and eFuse policy,
then ESP-IDF's flash layout, and finally how the SUF2 bootloader could fit
those mechanisms. The first three sections describe vendor mechanisms, not
protections already enabled by SUF2.

The current experimental demo does not enable hardware secure boot or flash
encryption, provision eFuses or disable ROM download/debug. Confirm the module,
flash/PSRAM configuration and silicon revision. The
[board guide](../../../firmware/boards/esp32s3/README.md) owns current layout,
packaging and recovery instructions. This document is an integration plan,
not a supported secure-boot configuration switch or provisioning recipe.

## 1. ESP32-S3 security architecture

### Secure Boot V2: authorization from reset

The normal protected boot chain is:

```text
Immutable first-stage ROM + eFuse boot policy
  -> authenticate the second-stage bootloader in external flash
  -> second stage authenticates the selected native application image
  -> load/map the verified image and transfer control
```

With Secure Boot V2 enabled, ROM verifies the second stage before executing
it. ESP-IDF's second stage then verifies the application. The ROM does not
directly verify every application partition: preserving the second stage's
verification and selection policy is essential when customizing it.

Native image authorization uses RSA-3072/RSA-PSS signatures. The image carries
the public key and signature block; eFuse stores an authorized public-key
digest, not the signing private key. Verification checks both the trusted-key
digest and the signature over the image. The native digest construction and
signature layout belong to the [vendor Secure Boot V2 guide](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/security/secure-boot-v2.html).

Secure boot detects unauthorized image changes; it does not make external
flash physically immutable or automatically isolate a compromised running
application. Runtime access, checked-byte protection through handoff and
fault-injection resistance need separate analysis.

### Flash encryption: stored-firmware confidentiality

Flash encryption uses the chip's XTS-AES hardware and eFuse-held secret keys
to protect selected external-flash contents. Hardware provides the decrypted
view needed for execution and supported flash access. Secure boot and flash
encryption are complementary: encryption does not replace signature checks.

Under ESP-IDF's encryption policy, the second stage, partition table and app
partitions are encrypted; other data partitions depend on their type and
flags. Do not assume every data partition is encrypted. Development and
release modes have different programming and service consequences; consult
the [flash encryption guide](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/security/flash-encryption.html)
before choosing one.

### Download, debug and recovery paths

UART ROM download, ROM USB download and debug access are separate policy
surfaces. Review what each permits after the final security configuration,
including whether it can start code, change flash or expose plaintext.

Enabling Secure Boot or flash encryption disables the ROM USB-OTG download
stack according to the vendor guide. This does not establish whether a
separately authenticated application's USB recovery stack works; that needs
its own hardware validation.

Secure boot alone does not supply firmware confidentiality or a rollback
floor. ESP-IDF has separate security mechanisms; their availability is not
evidence that the SUF2 demo integrates or enforces them.

## 2. eFuse policy and key storage

eFuses are on-chip one-time-programmable storage, not partitions in external
flash. Programming a bit from zero to one cannot be undone. Read/write
protection can further restrict access and future changes; reflashing or
erasing external flash does not reset this policy.

ESP32-S3 has six key blocks, `BLOCK_KEY0` through `BLOCK_KEY5`, with 256-bit
payloads and assigned key purposes. Secure Boot V2 supports up to three trusted
key digests; these are logical digest slots, not six interchangeable boot keys.
The [eFuse manager guide](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/api-reference/system/efuse.html)
states that `BLOCK_KEY5` cannot hold a flash-encryption key because of a
hardware erratum. Check applicable silicon errata before allocating blocks.

The following are policy groups to review, not a complete fuse map or values
to program:

| Policy group | Relevant fields or purpose | Architectural consequence |
| --- | --- | --- |
| Secure-boot enablement | `SECURE_BOOT_EN` | Makes ROM enforce second-stage signature verification on protected flash boot. |
| Boot trust anchors | `BLOCK_KEYn`, `KEY_PURPOSE_n` assigned as `SECURE_BOOT_DIGEST0/1/2` | Associates a stored digest with an authorized native-image signing key. |
| Boot-key revocation | `KEY_REVOKE0/1/2`, `SECURE_BOOT_AGGRESSIVE_REVOKE` | Removes trust permanently; aggressive revocation has different failure consequences. |
| Flash-encryption keys | Key blocks assigned XTS-AES purposes | Stores hardware-consumed secrets; key-size selection affects block allocation. |
| Flash-encryption state | `SPI_BOOT_CRYPT_CNT` | Controls encrypted flash boot according to its programmed state and protection. |
| Read/write protection | `RD_DIS`, `WR_DIS` and their field-specific controls | Restricts software visibility and further programming; not all fields share the same protection granularity. |
| Download/debug restrictions | UART download, download cache/encryption and JTAG policy fields | Limits alternate execution, programming and inspection routes independently of normal image signing. |

Boot-key digests and encryption keys need different protection:

- **Secure-boot digests are public trust material.** They and their purposes
  need write protection, but must remain readable for native verification.
  Read-protecting a boot digest can prevent boot.
- **Flash-encryption keys are secrets.** The intended configuration protects
  them from software readout and modification while allowing hardware use.
  Their protection is not a way to store an arbitrary software-readable AES
  key.
- **Unused boot-digest slots need an explicit policy.** ESP-IDF normally
  revokes unused slots unless configured otherwise. Reserving future trust
  capacity and preventing unauthorized key additions are lifecycle decisions,
  not defaults to copy without review.

Approve block allocation, key purposes, revocation, protection and service
policy together. Secure Boot enablement normally locks out later changes to
read protection; encryption-key provisioning and protection therefore need
the vendor-defined sequencing. A security-enabled first boot can perform
irreversible provisioning even without a separate fuse-burning command.

## 3. ESP-IDF flash map and image placement

ESP-IDF defines a bootloader placement and a configurable partition-table
scheme, not one mandatory full flash map for every ESP32-S3 product. Physical
flash offsets are different from the CPU's instruction/data mapping addresses.
The native image describes which segments are loaded into RAM or mapped from
flash.

The following is the vendor's **single factory app, no OTA example** for
ESP-IDF v5.5.6, not the SUF2 demo layout:

| Component | Physical flash offset | Meaning |
| --- | --- | --- |
| Second-stage bootloader | `0x0` | ESP32-S3 primary bootloader placement. |
| Partition table | `0x8000` by default | Configurable with `CONFIG_PARTITION_TABLE_OFFSET`; occupies a flash sector. |
| NVS | `0x9000` in this example | Persistent application/system data. |
| PHY initialization data | `0xf000` in this example | Optional partition-based PHY initialization data. |
| Factory application | `0x10000` in this example | Native application image selected by the standard factory boot policy. |

Only the primary bootloader placement is fixed here by the ESP32-S3 boot
scheme; the partition-table offset and data/app layout are project choices.
OTA configurations add OTA application slots and selection data. Partition
names and subtypes describe roles; they are not authentication decisions.
The partition table's MD5 checksum detects corruption, not malicious changes.

App partition offsets must meet ESP-IDF's alignment requirements. Native
secure signing also adds padding and signature storage. Enabling secure boot
or encryption can increase the second-stage size, so the default partition
table position must not be assumed sufficient for a custom loader.

Use the [vendor partition-table guide](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/api-guides/partition-tables.html)
and the generated build artifacts to check placement and bounds. Do not copy
another ESP chip's bootloader offset or confuse a physical partition address
with the image's execution address.

## 4. Fitting the SUF2 bootloader into that architecture

### Current demo placement

SUF2 already uses ESP-IDF's second-stage slot for a custom bootloader. Its USB
installer is a separate native recovery application, not another ROM stage.
The demo uses a relocated partition table and reserves recovery, signed
metadata and application storage rather than the standard OTA layout.

The authoritative current map is the
[board flash layout](../../../firmware/boards/esp32s3/README.md#default-flash-segments),
implemented by the [partition table](../../../firmware/boards/esp32s3/config/partitions.csv)
and [SDK defaults](../../../firmware/boards/esp32s3/config/sdkconfig.defaults).
That map is a starting point for review, not an approved secure-boot layout.
The SUF2 recovery application is also distinct from a vendor ROM recovery
bootloader mechanism; do not treat the two as interchangeable.

### Proposed authorization layers

The proposed chain preserves the vendor architecture and adds SUF2 policy:

```text
ROM + eFuse native boot trust
  -> native-authenticated custom SUF2 second stage
     -> native-authenticated USB recovery app
        -> authorize and install a SUF2 application package
     -> SUF2 installed-image authorization + native image verification
        -> application handoff
```

Both recovery and the normal application must remain authorized paths.
Secure Boot V2's native signing and SUF2 package signing are distinct roles
and formats. A valid SUF2 signature does not satisfy native signing, and
native signing does not replace SUF2 target and installed-image checks.
Keep both private signing keys off the device.

Review the custom second-stage startup and IDF security initialization,
verification calls and partition validation before enabling security options.
Keep the current single-authorized-partition fallback restriction; native
signature success must not authorize an app that failed SUF2 policy.

For this proposed layered design, produce natively signed recovery and app
BINs, then package the **complete final native-signed application BIN** through
SUF2 at the execution window defined by the
[board profile](../../../firmware/boards/esp32s3/README.md#application-signing-address-is-not-a-flash-offset).
Do not append or change bytes after SUF2 signing.

Qualify the existing signed-length native check against IDF's padding and
signature placement, receiver limits, partition bounds and bootloader growth.
Do not truncate signatures, silently broaden coverage or substitute a
physical partition offset for the SUF2 execution address.

If flash encryption is selected, qualify installer writes, metadata access
and boot hashing against the correct plaintext view. Raw-flash code cannot
be assumed compatible with encrypted partitions. Hardware XTS-AES keys are
separate from software-used SUF2 transit-encryption keys.

Review C and Rust second stages independently. The Rust integration still
uses IDF startup/selection and a C recovery app; a Rust boot check alone does
not qualify the whole protected chain. No firmware or flash-map changes are
implemented by this document.

## 5. Provisioning and recovery

Follow the [shared safety gate](README.md#provisioning-safety-gate). Read
existing eFuse state without modifying it and approve the complete key,
digest, protection, revocation and download/debug policy before any write.

ESP-IDF security-enabled startup can provision eFuses on first boot. Merely
flashing and resetting such firmware can therefore make irreversible changes.
Read the SDK's sequencing rules, including interactions between Secure Boot
and read-protected encryption keys; this guide provides no eFuse commands.

Never flash the blink project's generated bootloader. Initial product
provisioning needs an approved custom boot/recovery artifact; subsequent
applications use the signed SUF2 path. Decide how loader failure and key loss
are handled after ROM/debug restrictions, without relying on today's
unrestricted serial reflashing instructions.

## 6. Intended validation

In addition to the [shared checks](README.md#validation-and-evidence):

- Reject a wrong-key or modified second stage at the ROM boundary, and reject
  modified recovery firmware before it executes.
- Reject both a SUF2-authorized app lacking required native authorization and
  a natively authorized app that fails SUF2 policy. Exercise signature/padding
  boundaries and final image-length limits.
- Demonstrate authenticated SUF2BOOT recovery with no eligible application
  under the final download/debug policy.
- If encryption is enabled, test installation, installed-image hashing,
  recovery and interrupted writes through the encrypted storage path.

Extend the [ESP32-S3 hardware test plan](../../tests/esp32s3-hardware-test-plan.md)
when the integration is ready. Existing unprovisioned demo runs are not
Secure Boot V2 qualification.

## 7. References

Vendor pages below were consulted on 2026-12-05 for ESP-IDF v5.5.6, matching
the repository's dependency pin at that time. Recheck them for another SDK:

- [Secure Boot V2](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/security/secure-boot-v2.html):
  native signing, padding, eFuse use, first-boot enablement and restrictions.
- [Flash encryption](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/security/flash-encryption.html):
  encrypted partitions, key provisioning and update/service consequences.
- [eFuse manager](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/api-reference/system/efuse.html):
  one-time programming, block allocation, key purposes and protection.
- [Bootloader](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/api-guides/bootloader.html):
  second-stage responsibilities, placement and build-size constraints.
- [Partition tables](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/api-guides/partition-tables.html):
  standard examples, custom placement, partition roles and alignment.
- [Current demo integration](../platform-integration.md#esp32-s3):
  experimental profile and evidence boundary.

Reading vendor procedures does not validate their use with this custom loader.

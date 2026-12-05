# ESP32-S3 boot-chain recommendations

ESP32-S3 can authenticate SUF2 from reset using Secure Boot V2. ROM verifies
the SUF2 second-stage bootloader; that bootloader then verifies the selected
recovery or application image.

We recommend keeping ESP-IDF's initialization and image-loading services,
while replacing its application-selection policy with SUF2 checks.
Applications need two signatures: an ESP32 native signature and an independent
SUF2 package signature. Native-sign the application BIN first, then package
those exact bytes with SUF2.

Here, a **native image** means an ESP-IDF-format bootloader or application BIN,
rather than a SUF2 package.

**Scope:** This guide covers architecture. Provisioning needs a separately
approved procedure for the specific device.
The current demo does not enable hardware secure boot or flash encryption.
Its configuration limits are collected under [current demo compatibility](#current-demo-compatibility).
See the [board guide](../../../firmware/boards/esp32s3/README.md) for operational
instructions and the actual demo layout.

Read sections 1-3 for the chip's security mechanisms and flash layout, section 4
for the SUF2 design, and sections 5-7 for recovery, product decisions and
acceptance checks.

## 1. ESP32-S3 security architecture

### Secure Boot V2: trust from reset

With Secure Boot V2 enabled, each executable stage must be authenticated before
it runs:

```mermaid
flowchart TD
    Reset(["Reset"]) --> ROM["Immutable ROM"]
    Trust[("Native public-key digests<br/>and boot policy in eFuse")]
    ROM --> BootCheck{"Second stage authorized?"}
    Trust -.-> BootCheck
    BootCheck -->|yes| Stage["Authenticated second stage"]
    Stage --> AppCheck{"Selected native image authorized?"}
    Trust -.-> AppCheck
    AppCheck -->|yes| Run(["Load/map image and hand off"])
    BootCheck -->|no| Reject["Reject; do not execute"]
    AppCheck -->|no| Reject
```

Solid arrows show execution decisions; dashed arrows supply trust policy.
A failed image cannot run. A different image may be tried only if the shipped
policy permits it and its own checks succeed.

ROM's job ends with authenticating the second stage. That stage selects and
verifies the application, so a custom bootloader takes responsibility for
those decisions.

Native authorization uses RSA-3072/RSA-PSS. The public key and signature are
in a signature block appended to the native image; eFuse holds the authorized
public-key digest. The private signing key stays off-device.

That protected digest is a **trust anchor**: it identifies a signing key the
device accepts, independently of what an incoming image claims.

The [Secure Boot V2 guide](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/security/secure-boot-v2.html)
defines the digest construction, padding and signature-block layout. ROM starts
with the native second-stage image at physical flash offset `0x0` and finds the
appended signature block using that format. No key partition or partition-table
pointer is needed.

### Flash encryption and alternate entry paths

Flash encryption uses hardware XTS-AES and eFuse-held secret keys to protect
stored firmware. Under ESP-IDF's policy, the second stage, partition table and
application partitions are encrypted; encryption of other data partitions
depends on their type and flags. Signature checks remain mandatory whether
flash is encrypted or plaintext.

ESP-IDF's [flash encryption guide](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/security/flash-encryption.html)
describes development and release modes. The choice affects how manufacturing
and service can program the device.

UART ROM download, ROM USB download and JTAG are separate entry paths. Decide
which remain available after provisioning and whether each can execute code,
rewrite flash or expose plaintext. Enabling Secure Boot or flash encryption
disables the ROM USB-OTG download stack according to the vendor guide. That is
The SUF2 recovery application's USB stack runs separately from that ROM stack;
its operation under the final security settings needs hardware validation.

### What this design protects

The approved boot chain must reject unauthorized boot stages and application
images before execution. SUF2 also checks that the application matches the
device's package and target policy.

A compromised running application may still damage flash or deny service,
even when boot signatures are enforced. If that attacker is in scope, the
product needs write-access and isolation controls as well. During boot, the
checked bytes and their mapping must remain unchanged through handoff.

The [trust-chain requirements](../../reference/trust-chain.md#2-requirements-for-a-verified-boot-claim)
help define the attacker boundary for a verified-boot claim. This design leaves
rollback prevention, runtime isolation, fault-injection resistance and invasive
physical attacks to separate product work. Flash encryption is optional when
stored-firmware confidentiality is needed.

## 2. eFuse policy and key storage

eFuses live on-chip in one-time-programmable storage. Programming a bit from
zero to one cannot be undone, and the settings survive an external-flash erase.

```mermaid
flowchart LR
    subgraph Fuses["On-chip eFuses"]
        NativeTrust["Public boot-key digests<br/>enablement and revocation"]
        Encryption["Secret XTS-AES keys<br/>encryption state"]
        Access["Download/debug restrictions"]
    end
    NativeTrust --> Verify["ROM and second-stage<br/>native verification"]
    Encryption --> XTS["Hardware flash decryption"]
    Access --> Entry["Permitted service entry paths"]
    Flash[("External flash<br/>native images, signatures, data")]
    Flash -.-> Verify
    Flash --- XTS
```

The connections show which mechanisms use each eFuse setting. They give no
programming order; each policy and key field needs its own read/write protection.

ESP32-S3 has six 256-bit key blocks, `BLOCK_KEY0` through `BLOCK_KEY5`, with
assigned key purposes. Secure Boot V2 supports up to three logical trusted
digest slots. The [eFuse manager guide](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/api-reference/system/efuse.html)
states that `BLOCK_KEY5` cannot hold a flash-encryption key because of a
hardware erratum. Confirm the silicon revision and applicable errata before
allocating blocks.

| Policy | Fields or purpose | Decision needed |
| --- | --- | --- |
| Secure-boot enablement | `SECURE_BOOT_EN` | When ROM enforcement becomes permanent. |
| Native trust | `BLOCK_KEYn`, `KEY_PURPOSE_n` with `SECURE_BOOT_DIGEST0/1/2` | Which native signing authorities the device accepts. |
| Native-key revocation | `KEY_REVOKE0/1/2`, `SECURE_BOOT_AGGRESSIVE_REVOKE` | Which slots remain usable and whether aggressive revocation fits the service policy. |
| Flash encryption | XTS-AES key purposes, `SPI_BOOT_CRYPT_CNT` | Key/block allocation, encryption mode and final protection. |
| Read/write protection | `RD_DIS`, `WR_DIS` and field-specific controls | Which fields must remain readable and which changes must be prevented. |
| Download/debug access | UART, download cache/encryption and JTAG controls | Which service routes remain available under the final policy. |

Two protection rules are especially important:

- **Boot-key digests are public.** Write-protect the digests and their purposes,
  but keep them readable for native verification. Read-protecting a digest can
  prevent boot.
- **Flash-encryption keys are secret.** Protect them against software readout
  and   modification while allowing hardware use. SUF2 transit-encryption keys need
  separate storage suitable for their software use.

Unused native-digest slots also need a deliberate policy. ESP-IDF normally
revokes unused slots unless configured otherwise. Reserving future capacity
requires a controlled way to add a key and protect the reserved capacity.
Specify that lifecycle before choosing to leave slots available.

Approve allocation, protection, revocation and service access together.
Secure Boot enablement normally prevents later changes to read protection,
so encryption-key protection must follow the vendor's sequencing rules.
A security-enabled first boot can irreversibly provision eFuses even without
a standalone fuse-burning command.

## 3. ESP-IDF flash map and image placement

ESP-IDF fixes the primary bootloader placement and lets the project choose its
partition layout.

The following is the vendor's **single factory app, no OTA example** for
ESP-IDF v5.5.6:

| Component | Physical flash offset | Meaning |
| --- | --- | --- |
| Primary second-stage bootloader | `0x0` | ESP32-S3 bootloader placement. |
| Partition table | `0x8000` by default | Configurable with `CONFIG_PARTITION_TABLE_OFFSET`; occupies a flash sector. |
| NVS | `0x9000` in this example | Persistent application/system data. |
| PHY initialization data | `0xf000` in this example | Optional partition-based PHY data. |
| Factory application | `0x10000` in this example | Native application selected by factory boot policy. |

Only the primary bootloader placement is fixed here. Data/app positions and
the partition-table offset are project choices; OTA layouts add app slots and
selection data. Partition names and subtypes describe storage roles.
Firmware authorization still requires signatures; the table's MD5 checksum
only detects corruption.

Physical flash offsets are different from CPU execution addresses. A native
image describes the segments loaded into RAM or mapped from flash.
Application partitions must meet IDF alignment requirements, and native
signing adds padding and signature storage. A larger custom bootloader may
need a relocated partition table.

Check the final signed artifacts against the
[vendor partition-table rules](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/api-guides/partition-tables.html)
and partition bounds, rather than assuming the example offsets still fit.

### Where SUF2 fits in the map

SUF2 keeps the primary second stage at `0x0`. The demo relocates the partition
table and reserves a separate recovery application, signed metadata and one
application slot instead of standard A/B OTA storage.

The [board flash layout](../../../firmware/boards/esp32s3/README.md#default-flash-segments)
is the authoritative demo map, backed by its
[partition table](../../../firmware/boards/esp32s3/config/partitions.csv) and
[SDK defaults](../../../firmware/boards/esp32s3/config/sdkconfig.defaults).
Before enabling Secure Boot V2, size that layout for the final signed images.
USB recovery is an application selected by SUF2, while the ROM downloader is a
chip-level entry path.

## 4. SUF2 as the ESP32-S3 second-stage bootloader

This section answers three questions: who signs each image, when an application
may boot, and how an update becomes committed. First, separate the bootloader's
selection rules from the platform services it reuses.

### Keep platform services; replace selection policy

ROM loads SUF2 directly in place of ESP-IDF's default second-stage entry.
SUF2 supplies the boot-selection rules and reuses IDF's hardware initialization,
native-image loading/mapping and handoff services.

| Component | Responsibility |
| --- | --- |
| Immutable ROM | Authenticate and start the native-signed SUF2 second stage. |
| SUF2 second-stage policy | Check layout, saved state and recovery requests; allow only an eligible, authorized boot path. |
| ESP-IDF bootloader services | Initialize hardware, verify native images and load/map/start the authorized image. |
| Separate USB recovery application | Receive and authorize candidates; install, verify and commit them. |

The second stage itself must be a ROM-compatible native image carrying a
Secure Boot V2 signature. ROM cannot boot a raw SUF2 package.

### Choose who signs each image

Native Secure Boot V2 uses RSA-3072/RSA-PSS; SUF2 uses the specification's
ECDSA P-256 construction. One cryptographic pair cannot serve both layers.
Keep the SUF2 application-package pair independent in either native-key option.

The **key custodian** is the person or team controlling access to a signing key.

| Option | Native bootloader/recovery | Native applications | SUF2 packages | When to choose it |
| --- | --- | --- | --- | --- |
| 1. Shared native key | `K_native` | `K_native` | `K_suf2` | Simpler baseline when one authority owns native releases. |
| 2. Separate native keys | `K_boot` | `K_app` | `K_suf2` | Different custodians or release workflows need separate keys. |

We recommend option 1 as the baseline unless separate native custodians are
needed. It uses two signing pairs; option 2 uses three. These names describe
roles, not configured key IDs. Separate native keys add provisioning,
revocation and recovery decisions.

**Separate native keys divide signing work, but need not divide device
authority.** ROM treats provisioned native digests as a trust set. A key named
`K_app` may therefore also authorize a replacement second stage. If the product
requires bootloader-only and application-only permissions, specify where each
key is accepted and how those limits are enforced. Two eFuse digests alone
cannot establish that separation.

The following diagram shows option 1:

```mermaid
flowchart LR
    subgraph Signing["Off-device signing"]
        NativeKey["K_native private key"] -->|native-sign| Boot["Bootloader and recovery"]
        NativeKey -->|native-sign| App["Final application BIN"]
        App -->|package exact BIN bytes| Package["SUF2 package"]
        SUF2Key["K_suf2 private key"] -->|SUF2-sign| Package
    end
    subgraph Device["On-device public trust"]
        Digest[("K_native digest in eFuse")]
        Public["K_suf2 public key<br/>in authenticated loader/recovery"]
    end
    Digest -.->|native trust| Boot
    Digest -.->|native trust| App
    Public -.->|package trust| Package
```

Native images carry their public keys and signatures. The authenticated loader
and recovery contain the SUF2 public key; both private keys stay off-device.
The [specification](../../spec/suf2-specification.md#7-cryptographic-construction)
owns SUF2's signature construction.

The SUF2 key permits application updates, not loader/recovery replacement or
trust-policy changes. The native boot-signing key has broader authority: it can
sign a replacement verifier containing different SUF2 trust. Separate release
workflows still depend on that native root.

### When an application may boot

**Boot the application only when installation is durably committed, the
retained SUF2 manifest authorizes the installed bytes for the board's configured
keys, target and memory limits, and native verification succeeds.** Both
cryptographic checks are required on every application start, including after
a successful commit.

**Durably committed** means the verified image, its exact signed manifest and
the record linking that manifest to the application slot have been stored
completely and survive reset or power loss.

For this native-container profile:

- **Signing order:** native-sign the application, then SUF2-package the complete
  final BIN, including its padding and signature data. The BIN must stay
  unchanged afterward.
- **SUF2 coverage:** acceptance requires the configured target to match and
  every image byte to be covered and verified in installed plaintext storage.
  A valid manifest signature is only one part of that check.
- **Native reads:** parsing and verification must stay inside the
  SUF2-authorized container. All executable application bytes must come from
  that coverage.
- **Memory destinations:** segment loads, mappings and the entry point must
  stay within the board's permitted application memory. Reserved memory remains
  off-limits even for a correctly signed image.
- **Handoff:** both checks use the installed plaintext view. The verified bytes
  and their loading/mapping information must remain unchanged until execution.

Use the [board profile's execution window](../../../firmware/boards/esp32s3/README.md#application-signing-address-is-not-a-flash-offset),
not a physical partition offset. This is an experimental native-container
profile, not a flat-image conformance claim. Signed-container bounds, IDF
padding/signature placement and receiver capacity must agree.

The boot decision is:

```mermaid
flowchart TD
    Reset(["Reset"]) --> ROM{"ROM accepts SUF2 second stage?"}
    ROM -->|no| RootFailure["Second stage rejected<br/>SUF2 cannot run"]
    ROM -->|yes| Request{"Recovery requested?"}
    Request -->|no| Commit{"Valid application commit?"}
    Commit -->|yes| SUF2{"SUF2 boot checks pass?"}
    SUF2 -->|yes| Native{"Native image and memory checks pass?"}
    Native -->|yes| Run(["Hand off to checked application"])
    Request -->|yes| RecoveryCheck{"Native recovery checks pass?"}
    Commit -->|no| RecoveryCheck
    SUF2 -->|no| RecoveryCheck
    Native -->|no| RecoveryCheck
    RecoveryCheck -->|yes| Recovery(["Authenticated USB recovery"])
    RecoveryCheck -->|no| RecoveryFailure["Recovery rejected<br/>do not execute it"]
```

On every application start, SUF2 verifies the retained manifest and installed
image using the board's configured keys, target and allowed ranges. Invalid or
ambiguous saved state sends the board to recovery.

Pass only the selected authorized partition to IDF's loader. It must not fall
back to an application that failed SUF2 checks. If ROM rejects the second stage,
or the second stage rejects recovery, only a separately approved service route
may help; [recovery behavior](#5-recovery-behavior) explains those outcomes.

### Installation and durable eligibility

The design starts with the demo's single application slot. Recovery authorizes
the complete candidate before destructive writes. Once installation begins,
the previous application may be lost; preserving it would require another
storage strategy, such as A/B slots.

```mermaid
flowchart TD
    Receive["Receive complete candidate"]
    Receive --> Authorize{"SUF2 and native checks pass?"}
    Authorize -->|no| Reject["Reject and report<br/>installed app unchanged"]
    Authorize -->|yes| Prepare["Mark app slot uncommitted"]
    Prepare --> Write["Write image and signed manifest"]
    Write --> Check{"Installed SUF2 and native checks pass?"}
    Check -->|yes| Commit["Commit installation"]
    Commit --> Reboot(["Reboot through all boot checks"])
    Check -->|no| Recovery["Report failure; remain in recovery"]
    Prepare -.->|failure or interruption| Recovery
    Write -.->|failure or interruption| Recovery
    Commit -.->|torn or ambiguous commit| Recovery
```

Candidate storage has fixed limits, and received bytes remain untrusted until
the complete image passes authorization and coverage checks. Before overwriting
the application slot, durably record that it must not boot. It remains ineligible
throughout installation.

Keep the bootloader, partition table and recovery intact: an application update
has no permission to write them. Independent authenticated recovery must be
usable before application writes begin.

Freeze the checked candidate and its mapping. Reverify the source immediately
before destructive copying and preserve it during the copy. Check the stored
manifest and installed plaintext against the board's SUF2 keys, target and
allowed ranges, then apply native image and memory checks. Commit only after
the verified image, exact signed manifest and record linking them to the app
slot are durable. Keep the checked bytes and metadata unchanged through commit.

Storage or verification failures must be reported. The destination stays
ineligible, with the same checks required for the next attempt.

After reset, validate persistent state before using it. An uncommitted,
partial or ambiguously committed image is ineligible, even if its signature
happens to verify. Resume installation only after re-authenticating a complete
candidate and validating its saved mapping; otherwise require a fresh transfer.
Detailed resumption rules are in
[SUF2 storage and recovery](../../spec/suf2-specification.md#83-storage-and-recovery-choices);
the [commit requirements](../../spec/suf2-specification.md#91-candidate-verification-and-commit)
define what must be durable before boot eligibility is recorded.

With flash encryption enabled, installation, manifest access and boot hashing
must use the correct plaintext view. This needs encryption-aware storage access;
raw-flash reads/writes require their own compatibility checks. Hardware XTS-AES
and SUF2 transit encryption use separate keys.

## 5. Recovery behavior

Whether a device can be repaired depends on which part of the boot chain failed.
Every recovery route must still authenticate the code it starts:

| Condition | Required outcome | Availability consequence |
| --- | --- | --- |
| App invalid, absent or uncommitted | Authenticate and enter recovery. | Install a fresh authorized app if recovery is reachable. |
| Power loss during installation or commit | Keep ambiguous state ineligible; validate saved work. | The old app may be lost; a fresh package may be needed. |
| Recovery image invalid | Do not execute it. | Requires an approved service route, if one exists. |
| Second stage rejected by ROM | Do not execute it. | SUF2 cannot run; service depends on ROM/download policy. |
| App hangs | Use application-independent reset and recovery selection. | Requires those controls if user recovery is promised. |

For a product requiring recovery from a hung app, we recommend a separate
non-strapping button sampled by the authenticated second stage after reset.
The user holds that button while resetting through an application-independent
path, such as a reset control or power cycle. Pressing the recovery button
alone need not reset a hung device. Define the sampling window so the second
stage reads it before considering the application.

Recovery selected by the button follows the same verification rules. It still
needs functioning hardware, power and an intact recovery image.

### Application-requested recovery with the BOOT button

A running application should enter recovery through a normal restart, so ROM
and the second stage perform their checks again:

1. Debounce BOOT and require a deliberate hold to avoid accidental resets.
2. Wait for release. ESP32-S3 BOOT is GPIO0, a strapping pin; holding it through
   reset can select the ROM downloader rather than SUF2 flash boot.
3. Store a one-shot request in the shared reset-retained RTC area, then perform
   a software restart.
4. The second stage consumes and clears the request, skips normal application
   selection and authenticates recovery before loading it.

The [C blink implementation](../../../firmware/boards/esp32s3/blink/main/blink.c)
already uses a one-second hold and release, then calls
`suf2_esp32_set_update_request()` and `esp_restart()`. The
[RTC helper](../../../firmware/boards/esp32s3/suf2-boot/src/boot/update_request.h)
defines the request shared with the second stage.

The application and second stage must agree on the RTC reservation and request
format. This request can be lost when power is removed. It only selects recovery;
changing trusted keys or accepting unsigned packages remains forbidden.
The independent reset-time button described above would require further
integration work.

### Current demo compatibility

| Capability | Current C demo |
| --- | --- |
| Replacement second stage | Present; reuses IDF bootloader services. |
| Custom SUF2 P-256 keys | Public trust is configurable; development or offline signing is supported. |
| BOOT-triggered recovery | One-second hold, release, one-shot request and restart. |
| Either protected native-key option | Requires integration changes. |
| Hardware Secure Boot V2 or flash encryption | Disabled and rejected by the configuration guard. |
| Hardware checks of the protected boot chain | Not established by unprovisioned demo runs. |

The [second-stage entry](../../../firmware/boards/esp32s3/suf2-boot/boot/main/boot_select.c)
and its [component registration](../../../firmware/boards/esp32s3/suf2-boot/boot/main/CMakeLists.txt)
show the replacement arrangement. The
[shared CMake configuration](../../../firmware/boards/esp32s3/suf2_esp32s3.cmake)
owns the key inputs and provisioning guard; the
[SDK defaults](../../../firmware/boards/esp32s3/config/sdkconfig.defaults)
disable hardware secure boot and flash encryption.

`SUF2_TRUSTED_KEYS` supplies the SUF2 public keys. Development packaging uses
`SUF2_SIGNING_KEY`; release packages can be signed offline. IDF native RSA
signing needs separate settings. The default keys are intentionally public test
fixtures and must never be used for a product. With hardware secure boot
disabled, IDF image validation is not evidence of RSA signature enforcement.

Keep the provisioning guard until the integration accounts for IDF security
startup, native signing, signed-image bounds and encrypted storage if selected.
Then check the complete boot/recovery chain on authorized hardware. Assess C
and Rust integrations separately.

## 6. Decisions before provisioning

Resolve these choices before writing a product-specific procedure:

| Decision | Recommended starting point or required answer |
| --- | --- |
| Security claim | Define attacker capabilities; do not include runtime isolation or rollback prevention without a separate design. |
| Signing ownership | Shared native key plus independent SUF2 key; separate native custodians when needed. |
| Key lifecycle | Allocate/revoke native slots, plan lost-key handling, and authorize any bundled SUF2 trust changes. |
| Storage promise | Single-slot replacement with intact recovery; old-app preservation requires a different design. |
| Recovery entry | BOOT-requested restart; independent reset/button controls if hung-app recovery is required. |
| Final layout | Signed images fit; native reads, segment destinations and entry points satisfy local bounds. |
| Encryption | If confidentiality is required, choose mode, key blocks and plaintext read/write paths. |
| Service access | Identify remaining service routes; explicitly accept any failures that cannot be repaired in the field. |

Follow the [shared provisioning safety gate](README.md#provisioning-safety-gate):
identify the module, flash/PSRAM configuration and silicon revision, inspect
existing eFuses read-only, and approve the complete policy and sequence before
any write.

Security-enabled IDF startup can provision eFuses on first boot. Flashing and
resetting such firmware is therefore itself a provisioning operation.
Use vendor sequencing for Secure Boot and encryption-key protection; this
guide intentionally provides no fuse-burning commands.

Never flash the blink project's generated bootloader. Initial provisioning
uses an approved custom boot/recovery artifact; subsequent applications use
the authenticated SUF2 update path. Loader or trust-policy maintenance needs
separate authorization, not an ordinary application package.

## 7. Intended acceptance checks

The following outcomes are required in addition to the
[shared checks](README.md#validation-and-evidence). They describe intended
results; no execution results are reported here.

### Boot and signing boundaries

- **Boot stages:** ROM rejects wrong-key or modified second stages, and the
  second stage rejects modified recovery before execution. Record the service
  outcome when either cannot run.
- **Two signatures:** neither a SUF2-valid/native-invalid application nor a
  native-valid/SUF2-invalid application may boot. Wrong SUF2 keys and targets
  must also be rejected.
- **Container and memory bounds:** padding/signature boundaries and receiver
  limits are enforced. Native application reads and executable bytes stay
  within the signed container; disallowed segment destinations, mappings and
  entry points are rejected.
- **Separate native keys:** record which images ROM and the second stage accept
  for each key, including a loader signed with `K_app`. The observed authority
  matters more than the key's assigned name.

### Installation and interruption

- **Commit state:** uncommitted, partial and torn/ambiguous records prevent boot,
  even with a correctly signed image. Every boot still checks the retained
  manifest and installed image.
- **Power loss:** interrupt destination invalidation, image writes, manifest
  retention and commit. Recovery must remain intact and the destination
  ineligible. Resumption needs a re-authenticated complete candidate or a fresh
  transfer.
- **Write permissions:** application updates leave loader, partition-table,
  recovery and trust-policy storage untouched. If runtime compromise is in
  scope, assess writes from a running application separately.

### Recovery and service

- **Button entry:** with a valid app installed, a qualified BOOT hold/release
  followed by restart enters recovery without starting the app again. Check
  one-shot clearing and GPIO0 held through reset. An independent selector, if
  required, must work with a hung app using its hold/reset interaction and
  sampling window, without app cooperation.
- **Final device settings:** native USB recovery works with no eligible app
  under the shipped download/debug restrictions. If flash encryption is chosen,
  repeat installation, hashing and interruption checks using encrypted storage's
  plaintext view.

Extend the [hardware test plan](../../tests/esp32s3-hardware-test-plan.md) when
the integration is ready. Existing unprovisioned demo tests do not qualify this
protected chain.

## 8. References

Vendor pages were consulted on 2026-12-05 for ESP-IDF v5.5.6, matching the
repository's dependency pin at that time. Recheck them for another SDK:

- [Secure Boot V2](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/security/secure-boot-v2.html):
  native signing, padding, eFuse use, first-boot enablement and restrictions.
- [Flash encryption](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/security/flash-encryption.html):
  encrypted partitions, provisioning and service consequences.
- [eFuse manager](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/api-reference/system/efuse.html):
  block allocation, purposes and protection.
- [Bootloader](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/api-guides/bootloader.html):
  second-stage responsibilities, placement and size constraints.
- [Partition tables](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/api-guides/partition-tables.html):
  examples, custom placement and alignment.
- [SUF2 security design](../../security/security-design.md):
  package authorization, platform responsibilities and explicit non-features.
- [Current platform integration](../platform-integration.md#esp32-s3):
  experimental profile and evidence boundary.

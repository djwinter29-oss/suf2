# ESP32-S3 boot-chain recommendations

ESP32-S3 can authenticate SUF2 from reset using Secure Boot V2. ROM verifies
the SUF2 second-stage bootloader; that bootloader then verifies the selected
recovery or application image.

Throughout this guide, **second-stage bootloader** means **SUF2**. ROM loads
SUF2 directly; there is no intervening default ESP-IDF bootloader. References
to stock ESP-IDF explain its image format, platform services and integration
constraints, not an alternative boot stage.

We recommend keeping ESP-IDF's initialization and image-loading services,
while replacing its application-selection policy with SUF2 checks.
The proposed chain uses two signing pairs with different jobs: RSA signs the
SUF2 second stage for ROM, and P-256 signs SUF2 application packages for that
second stage. Applications do not need an additional RSA signature in this
design.

Here, a **native image** means an ESP-IDF-format bootloader or application BIN,
rather than a SUF2 package. "Native" describes the image format, not its signing
algorithm.

**Scope:** This guide covers architecture. Provisioning needs a separately
approved procedure for the specific device.
The reference provisioning and service profile uses unencrypted flash.
Flash-encrypted loader/key replacement and repair need a separate service
design; they are outside this guide's profile.
The current demo does not enable hardware secure boot or flash encryption.
Its configuration limits are collected under [current demo compatibility](#current-demo-compatibility).
See the [board guide](../../../firmware/boards/esp32s3/README.md) for operational
instructions and the actual demo layout.

To understand the boot chain, start with the
[security architecture](#1-esp32-s3-security-architecture) and
[SUF2 design](#4-suf2-as-the-esp32-s3-second-stage-bootloader).
For a demo build, go straight to [commands available today](#commands-available-today).
Product provisioning starts with the [decisions](#6-decisions-before-provisioning)
and [required integration](#required-integration-work); the
[future command reference](#future-provisioning-command-reference) applies only
after qualification.

## 1. ESP32-S3 security architecture

### Secure Boot V2: trust from reset

With Secure Boot V2 enabled, ROM authenticates SUF2 using RSA. SUF2 then
authenticates applications and recovery using its embedded P-256 public key:

```mermaid
flowchart TD
    Reset(["Reset"]) --> ROM["Immutable ROM"]
    Trust[("Native public-key digests<br/>and boot policy in eFuse")]
    AppTrust["P-256 public key<br/>embedded in SUF2"]
    ROM --> BootCheck{"SUF2 RSA signature accepted?"}
    Trust -.-> BootCheck
    BootCheck -->|yes| Stage["Authenticated SUF2"]
    Stage --> AppCheck{"SUF2 and container checks pass?"}
    AppTrust -.-> AppCheck
    AppCheck -->|yes| Run(["Load/map image and hand off"])
    BootCheck -->|no| Reject["Reject; do not execute"]
    AppCheck -->|no| Reject
```

Solid arrows show execution decisions; dashed arrows supply trust policy.
A failed image cannot run. A different image may be tried only if the shipped
policy permits it and its own checks succeed.

ROM loads and authenticates SUF2 before starting it. SUF2 selects and verifies
the application or recovery image before handoff.

ROM authorization uses RSA-3072/RSA-PSS. The RSA public key and signature are
in a block appended to the SUF2 bootloader image. ROM checks the public key's
SHA-256 digest against an authorized, non-revoked digest in eFuse and verifies
the image signature. The private signing key stays off-device.

That protected digest is a **trust anchor**: it identifies a signing key the
device accepts, independently of what an incoming image claims.

Stock ESP-IDF expects RSA signatures for applications. Our SUF2 application
checks use P-256 instead; section 4 explains the required adaptation of IDF's
application-loading path.

The [Secure Boot V2 guide](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/security/secure-boot-v2.html)
defines the digest construction, padding and signature-block layout. ROM starts
with the native SUF2 bootloader image at physical flash offset `0x0` and finds the
appended signature block using that format. No key partition or partition-table
pointer is needed. The digest uses the vendor-defined public-key representation,
not the contents of a PEM file.

### Flash encryption and alternate entry paths

Flash encryption uses hardware XTS-AES and eFuse-held secret keys to protect
stored firmware. Under ESP-IDF's policy, the second stage, partition table and
application partitions are encrypted; encryption of other data partitions
depends on their type and flags. Signature checks remain mandatory whether
flash is encrypted or plaintext.

ESP-IDF's [flash encryption guide](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/security/flash-encryption.html)
describes development and release modes. The choice affects how manufacturing
and service can program the device.

**Transit encryption is not flash readout protection.** In this guide's
unencrypted-flash profile, SUF2, recovery and the application are stored in
plaintext in external SPI flash. An attacker who can read that chip directly
can obtain the images, even if the update was delivered in an encrypted package.

That limits the practical value of SUF2 transit encryption against physical
readout. If the device is kept physically secure, transit encryption can still
protect selected package content from observers on the delivery path. Hardware
flash encryption serves a different purpose: protecting the stored images from
raw flash reads.

A stolen SUF2 transit-encryption key exposes protected package content and
removes the encryption layer's tamper protection, but **does not grant firmware
signing authority**. With a trusted boot chain and correct verification, SUF2
still requires a valid P-256 manifest signature and matching plaintext image
digests before an application or recovery image can run. Knowing the encryption
key alone does not make altered firmware acceptable. An attacker may still
corrupt storage or cause denial of service, and older valid signed images remain
replayable without device-enforced rollback protection. See the
[encryption and authorization distinction](../../security/security-design.md#security-implications-for-integrators).

UART ROM download, ROM USB download and JTAG are separate entry paths. Decide
which remain available after provisioning and whether each can execute code,
rewrite flash or expose plaintext. Enabling Secure Boot or flash encryption
disables the ROM USB-OTG download stack according to the vendor guide.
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
    NativeTrust --> Verify["ROM RSA verification<br/>of SUF2"]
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
  and modification while allowing hardware use. SUF2 transit-encryption keys
  need separate storage suitable for their software use.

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
ESP-IDF v5.5.6. It illustrates placement rules; in this guide, SUF2 occupies
the primary bootloader location, subject to image sizing:

| Component | Physical flash offset | Meaning |
| --- | --- | --- |
| Primary bootloader location | `0x0` | Fixed location for the SUF2 second-stage image. |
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
Application partitions must meet IDF alignment requirements. RSA signing adds
padding and signature storage to the second-stage image; the application
container in this design is signed through its SUF2 manifest. A larger custom
bootloader may need a relocated partition table.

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
may boot, and how an update becomes committed. The starting point is deciding
which work belongs to SUF2 and which stays with IDF.

### What SUF2 changes

ROM loads SUF2 directly in place of ESP-IDF's default second-stage entry.
SUF2 supplies the boot-selection rules and reuses IDF's hardware initialization,
native-image loading/mapping and handoff services.

| Component | Responsibility |
| --- | --- |
| Immutable ROM | Check the RSA public-key digest and signature, then start the SUF2 second stage. |
| SUF2 second-stage policy | Check layout and saved state; verify P-256 manifests and installed bytes before starting an application or recovery. |
| ESP-IDF platform services | Initialize hardware and parse/load/map/start only the SUF2-authorized image. The application-loading path needs custom integration. |
| Separate USB recovery application | Receive and authorize candidates; install, verify and commit them. |

SUF2 itself must be a ROM-compatible native bootloader image carrying a
Secure Boot V2 signature. ROM cannot boot a raw SUF2 package.

### Two keys, two signing roles

The RSA pair belongs to the bootloader release process. The P-256 pair belongs
to application signing. Their private keys sign; their public keys verify.
Neither private key is stored on the board.

A **key custodian** is the person or team controlling access to a signing key.

| Pair | Private-key use | Public trust and verifier |
| --- | --- | --- |
| `K_boot`: RSA-3072 | Sign the final native SUF2 second-stage image. | RSA public key in its signature block; authorized SHA-256 digest in eFuse. ROM verifies it. |
| `K_app`: ECDSA P-256 | Sign SUF2 manifests authorizing application and recovery BINs. | Public key embedded in the RSA-authenticated second stage and authenticated recovery. SUF2 verifies it. |

These are two pairs in total. `K_app` does not occupy an RSA digest slot in
eFuse, and its public key cannot sign an application. The role names here are
not configured SUF2 key IDs.

```mermaid
flowchart LR
    subgraph Signing["Off-device signing"]
        BootKey["K_boot RSA private key"] -->|RSA-sign| Boot["Final SUF2 second stage<br/>app public key and recovery manifest"]
        App["Final application/recovery BINs"] -->|SUF2-package exact bytes| Package["P-256-signed manifests/packages"]
        AppKey["K_app P-256 private key"] -->|SUF2-sign| Package
        Package -->|embed recovery manifest only| Boot
    end
    subgraph Device["On-device public trust"]
        Digest[("K_boot RSA digest in eFuse")]
        Public["K_app P-256 public key<br/>in authenticated loader/recovery"]
    end
    Digest -.->|ROM trust| Boot
    Public -.->|SUF2 trust| Package
```

The P-256 signature belongs to the SUF2 manifest, which binds the complete
application BIN through its digest and target information. The
[specification](../../spec/suf2-specification.md#7-cryptographic-construction)
owns that construction.

Ordinary application packages can update only the application slot. They cannot
replace the loader, recovery or its retained manifest, or change trusted keys.
The RSA boot-signing authority can release a replacement verifier with a
different `K_app` public key, so it remains the root authority.

Use a product-specific `K_boot` by default. ROM checks the RSA key and image,
not the SUF2 product name. Sharing a boot key across products broadens which
loaders their devices may accept; the later application-target checks cannot
narrow ROM's loader authorization. Any shared RSA root needs an explicit
cross-product authorization assessment.

### Authenticate recovery before it runs

The USB recovery firmware is also an application and uses `K_app` for SUF2
authentication. For this proposed integration, embed its exact P-256-signed
manifest in the second-stage image before RSA-signing that image. The second
stage then checks the recovery BIN against that manifest before every recovery
start.

Its recovery storage mapping and allowed ranges are fixed by the authenticated
loader, separately from normal application storage. A normal app package cannot
be substituted as recovery. The recovery image and embedded manifest stay
outside ordinary application-update writes. Updating recovery requires a
separately authorized boot/recovery release, including a new RSA-signed second
stage when its embedded manifest changes.

This adds no third signing key or RSA signature to the recovery application.
It does require recovery-manifest retention and verification that the current
demo does not implement. Check the larger second-stage artifact against its
reserved flash space.

### Changing the application key or recovery image

Changing `K_app` requires a new RSA-signed SUF2 loader. Build recovery with the
new application public key, sign its manifest with the matching private key,
and embed that manifest in the replacement loader. Treat the loader, recovery
BIN and manifest as one service release.

This guide uses **ROM UART download through a USB-to-UART bridge** for that
service operation. The bridge may be connected to a separate USB connector on
the carrier board. It is distinct from the native USB-OTG connection where
the recovery app exposes SUF2BOOT. This service profile uses unencrypted flash;
encrypted loader/key replacement and repair require a separate design.

Retain the vendor's **Secure UART Download mode** if this service path is
required. It permits basic flash writes but blocks arbitrary downloaded code
from executing; Espressif tools need `--no-stub` in that mode. ROM still checks
the RSA-signed loader on flash boot, and SUF2 checks applications and recovery.
See the [UART download policy](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/security/security.html#uart-download-mode).

The service procedure must account for an interrupted replacement:

| State | Expected behavior |
| --- | --- |
| Original loader/recovery pair intact | Existing boot and recovery checks continue to apply. |
| Only one artifact replaced, or a write incomplete | SUF2BOOT may be unavailable. Restore the complete matching release through the retained ROM UART service path. |
| Matching replacement pair verified | Recovery can install an app signed by the new `K_app`. Old-key apps are rejected if that key is no longer trusted. |

Plan for downtime during replacement. Before starting, confirm that the
secured device's ROM UART mode and selected tools can restore the pair, and
keep the complete signed repair release available.

For an application-key change, keep the existing RSA boot key. No new eFuse
digest is needed; do not repeat the initial fuse-provisioning procedure.

**This supports key replacement on an individual serviceable device, not
fleet key-lifecycle management.** Each device needs its own UART service
operation and verification, with downtime while the pair is replaced.
That is not a practical rotation strategy for a large or remotely deployed
fleet. Fleet rollout, trust-state tracking and coordinated recovery need a
separate design. Permanent key retirement also depends on the
[rollback protections discussed below](#9-threat-model-coverage-and-remaining-gaps).

Immutable ROM does not guarantee a usable service port. If final eFuse policy
disables UART download, this design provides no field loader/key replacement
or guaranteed repair after loader/recovery damage. A loader that never writes
itself can still be damaged by another writer; write-access controls and
availability limits remain part of the product assessment.

### Where stock ESP-IDF needs adaptation

With Secure Boot V2 enabled, stock ESP-IDF application verification expects an
RSA signature. A P-256 SUF2 manifest cannot satisfy that check. The intended
integration therefore needs a custom authenticated application-loading path:
SUF2 supplies mandatory authorization, while native container parsing,
length/segment checks and permitted memory mappings remain enforced.

This is not achieved by removing the demo's guard or enabling validation-skip
options. Every normal, recovery and fallback path must pass SUF2 authorization
before application execution. Retain IDF platform services only where their
startup, loading and security behavior has been reconciled with that rule.

### When an application may boot

**Boot the application only when installation is durably committed, the
retained SUF2 manifest authorizes the installed bytes for the board's configured
P-256 key, target and memory limits, and native container checks succeed.**
SUF2 authentication is required on every application start, including after a
successful commit. Native format checks are not an additional RSA signature.

**Durably committed** means the verified image, its exact signed manifest and
the record linking that manifest to the application slot have been stored
completely and survive reset or power loss.

For this native-container profile, finish building the application BIN before
SUF2 packaging. Sign its manifest with the P-256 private key. The complete BIN,
including its headers, segments and included padding, must stay unchanged
afterward; no native RSA application-signing step is required.

A valid manifest signature is only the first part of SUF2 acceptance. The
configured target also has to match, and every image byte has to be covered and
verified in installed plaintext storage.

Native container parsing and checks are bounded by that SUF2-authorized container.
All executable application bytes must come from its coverage. Segment loads,
mappings and the entry point also have to fit the board's permitted application
memory; a correctly signed image still has no permission to use reserved memory.
Executable page mapping must not expose bytes beyond the authenticated BIN.
Any required mapping padding must be included before P-256 signing; otherwise
reject the image rather than silently broadening its signed coverage.

SUF2 authentication and native parsing read the installed plaintext view.
From verification through handoff, the bytes and their loading/mapping
information stay unchanged until the processor starts the application.

Use the [board profile's execution window](../../../firmware/boards/esp32s3/README.md#application-signing-address-is-not-a-flash-offset),
not a physical partition offset. This is an experimental native-container
profile, not a flat-image conformance claim. Signed-container bounds, IDF
alignment and receiver capacity must agree.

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
    Request -->|yes| RecoveryCheck{"Recovery SUF2 and container checks pass?"}
    Commit -->|no| RecoveryCheck
    SUF2 -->|no| RecoveryCheck
    Native -->|no| RecoveryCheck
    RecoveryCheck -->|yes| Recovery(["Authenticated USB recovery"])
    RecoveryCheck -->|no| RecoveryFailure["Recovery rejected<br/>do not execute it"]
```

Invalid or ambiguous saved state sends the board to recovery.

Pass only the selected authorized partition to IDF's loader. It must not fall
back to an application that failed SUF2 checks. If ROM rejects the second stage,
or the second stage rejects recovery, only a separately approved service route
may help; [recovery behavior](#5-recovery-behavior) explains those outcomes.

### Installing an update

The design starts with the demo's single application slot. Recovery authorizes
the complete candidate before destructive writes. Once installation begins,
the previous application may be lost; preserving it would require another
storage strategy, such as A/B slots.

```mermaid
flowchart TD
    Receive["Receive complete candidate"]
    Receive --> Authorize{"SUF2 and container checks pass?"}
    Authorize -->|no| Reject["Reject and report<br/>installed app unchanged"]
    Authorize -->|yes| Prepare{"App slot durably ineligible?"}
    Prepare -->|no| Stop["Stop before image writes<br/>report failure"]
    Prepare -->|yes| Write["Write image and signed manifest"]
    Write --> Check{"Stored SUF2 and container checks pass?"}
    Check -->|yes| Commit["Commit installation"]
    Commit --> Reboot(["Reboot through all boot checks"])
    Check -->|no| Recovery["Report failure; remain in recovery"]
    Write -.->|failure or interruption| Recovery
    Commit -.->|torn or ambiguous commit| Recovery
```

Candidate storage has fixed limits, and received bytes remain untrusted until
the complete image passes authorization and coverage checks. Before overwriting
the application slot, durably record that it must not boot. If that invalidation
cannot be made durable, stop before writing application bytes. The original
image remains unchanged and may boot only if its commit record is still valid
and all boot checks pass. A torn or ambiguous record sends the board to recovery.

Keep the bootloader, partition table and recovery intact: an application update
has no permission to write them. Independent authenticated recovery must be
usable before application writes begin.

Once accepted, the candidate and its mapping stay frozen. Recovery reverifies
the source immediately before destructive copying and preserves it during the
copy.

After copying, recovery checks the stored manifest and installed plaintext
against the board's P-256 key, target and allowed ranges, then applies native
container and memory checks. Installation can be committed only after the
verified image, exact signed manifest and record linking them to the app slot
are durable.
The checked bytes and metadata stay unchanged through commit.

Once the slot is durably invalidated, it remains ineligible until a complete,
verified commit. Report failed writes or checks and keep ambiguous commit
state ineligible. The next attempt goes through the same checks.

After reset, recovery validates the saved state before using it. A valid
signature cannot make an uncommitted, partial or ambiguously committed image
eligible. Installation can resume only after recovery re-authenticates a complete
candidate and validates its saved mapping. If that data is unavailable or fails
the checks, a fresh transfer is required.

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
Every recovery route must still authenticate the code it starts. For the
reference unencrypted service profile:

| Condition | Required outcome | Availability consequence |
| --- | --- | --- |
| App invalid, absent or uncommitted | Authenticate and enter recovery. | SUF2BOOT is available while the loader, recovery image and hardware remain intact. |
| Power loss during installation or commit | Keep ambiguous state ineligible; validate saved work. | The old app may be lost; a fresh package may be needed. |
| Recovery image invalid | Do not execute it. | Repair through retained ROM UART service; otherwise no guaranteed recovery. |
| Second stage rejected by ROM | Do not execute it. | SUF2 cannot run; retained ROM UART service is needed for repair. |
| Loader/recovery replacement interrupted | Reject incomplete or mismatched artifacts. | SUF2BOOT may be lost until the service release is restored. |
| App hangs | Use application-independent reset and recovery selection. | Requires those controls if user recovery is promised. |

**An optional hardware change is a dedicated recovery button.** Hold it while
using an independent reset control or cycling power to request SUF2 recovery,
even if the application has hung. SUF2 already runs on normal flash boot; the
button selects its recovery application, not the ROM downloader. Pressing the
button alone need not reset the device.

This needs both circuit work and a demo change:

1. Choose an exposed, unused, non-strapping GPIO using the exact board and
   module schematics. Keep it clear of flash, PSRAM, native USB and required
   UART service connections. For an active-low button, use a suitable pull-up
   to the board's 3.3 V I/O supply and a momentary switch to ground; do not leave
   the input floating. Keep the existing GPIO0 BOOT control separate for ROM
   download service.
2. Update the SUF2 second stage to configure and sample that board-specific
   input before normal application selection. Use a bounded debounce window;
   do not wait indefinitely for the button to be released. A held button
   requests authenticated recovery without application cooperation or an RTC
   request. When it is not held, preserve normal application selection and the
   existing one-shot RTC recovery request.

Recovery selected by the button follows the same verification rules. It still
needs functioning hardware, power and an intact recovery image. It cannot
override ROM rejection of the second stage or authorize an invalid recovery
image.

### Returning to recovery from a running app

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
| Dedicated reset-time recovery button | Proposed; requires circuit changes and second-stage GPIO integration. |
| RSA-authenticated loader with P-256-only applications | Proposed design; requires a custom application-loading path. |
| P-256-authenticated recovery | Requires embedded recovery-manifest retention and boot verification. |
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
bootloader signing needs separate settings. The default keys are intentionally
public test fixtures and must never be used for a product. With hardware secure
boot disabled, IDF image validation is not evidence of RSA signature enforcement.

Keep the provisioning guard until the integration accounts for IDF security
startup, RSA bootloader signing, mandatory SUF2 application/recovery checks,
container bounds and encrypted storage if selected. Then check the complete
boot/recovery chain on authorized hardware. Assess C and Rust integrations
separately.

## 6. Decisions before provisioning

Resolve these choices before writing a product-specific procedure:

| Decision | Recommended starting point or required answer |
| --- | --- |
| Security claim | Define attacker capabilities; do not include runtime isolation or rollback prevention without a separate design. |
| Signing ownership | Product-specific RSA boot trust by default; independent P-256 application signing authority. |
| Key lifecycle | Plan native RSA key handling; change P-256 trust through a paired loader/recovery service release. |
| Recovery trust | Embed its P-256-signed manifest in the RSA-signed loader; protect both from ordinary app updates. |
| Storage promise | Single-slot replacement with intact recovery; old-app preservation requires a different design. |
| Recovery entry | BOOT-requested restart; dedicated non-strapping button and independent reset if hung-app recovery is required. |
| Final layout | RSA-signed loader, embedded recovery manifest and application containers fit; native reads and memory destinations satisfy local bounds. |
| Encryption | Reference service uses unencrypted flash. Encrypted products need separate storage integration and loader/key service design. |
| Service access | Retain Secure UART Download mode through the USB-to-UART bridge for loader/recovery repair and key changes. Disabling it removes that service promise. |

Follow the [shared provisioning safety gate](README.md#provisioning-safety-gate):
identify the module, flash/PSRAM configuration and silicon revision, inspect
existing eFuses read-only, and approve the complete policy and sequence before
any write.

Security-enabled IDF startup can provision eFuses on first boot. Flashing and
resetting such firmware is therefore itself a provisioning operation.
Use vendor sequencing for Secure Boot and encryption-key protection; this
guide's section 7 provides gated manual command examples, not a universal
fuse-burning sequence.

Never flash the blink project's generated bootloader. Initial provisioning
uses an approved custom boot/recovery artifact; subsequent applications use
the authenticated SUF2 update path. Loader or trust-policy maintenance needs
separate authorization, not an ordinary application package.

## 7. From the demo to a secured ESP32-S3

Use this section in three parts: build and package the demo with today's tools,
complete the required integration, then consult the future provisioning
reference. The acceptance rules are in [section 4](#4-suf2-as-the-esp32-s3-second-stage-bootloader).

Check the carrier board's wiring to find the right connection. The two
interfaces have different jobs in the proposed protected device:

| Interface | Use |
| --- | --- |
| Native USB-OTG | Normal application updates through SUF2BOOT while authenticated recovery is running. |
| USB-to-UART bridge | ROM service for signed loader/recovery releases and key changes, while final device policy permits it. |

Connector count and labels depend on the carrier board.

Commands use Bash on Linux, from the repository root. Do not paste the whole
section into a shell: resetting, flashing and fuse programming need
target-specific authorization. The future commands cannot secure today's demo.
The Espressif examples use the underscore command names accepted by esptool
4.14.0 in the local ESP-IDF environment; check help if your SDK installs another
version.

### Commands available today

Install the [board guide's host prerequisites](../../../firmware/boards/esp32s3/README.md#1-build-the-two-images)
and OpenSSL first. These examples are for the C demo; they do not configure
the separate Rust integration.

Fetch the pinned dependencies and install the ESP32-S3 toolchain if it is not
already installed:

```sh
cmake '-DSUF2_FETCH=esp-idf;tinyusb;mbedtls' \
  -P firmware/boards/cmake/suf2_dependencies.cmake
firmware/lib/esp-idf/install.sh esp32s3
```

Activate the SDK in the shell where you will run the remaining commands. Build
runners activate it only for their own processes.

```sh
set -e -o pipefail
REPO="$PWD"
. "$REPO/firmware/lib/esp-idf/export.sh"

WORK="$REPO/build/esp32s3-guide"
KEYDIR="$HOME/suf2-signing/mydevice/esp32s3"
PORT=/dev/ttyUSB0
PRODUCT=MYDEVICE
FAMILY=0xc47e5767
KEY_ID=1
umask 077
mkdir -p "$WORK"

idf.py --version
python -m esptool version
python -m espsecure --help
python -m espefuse --help
```

Replace the port, product and family with the values approved for your board.
The family shown is the demo default, not a newly allocated product identifier.
Keep the same product, family and key ID throughout building and packaging.
Choose a matching product-specific `KEYDIR` outside the repository. Use a new,
empty directory on the controlled signing machine and keep private keys and
secret-key records out of version control.

1. **Inspect the board.** Record the module, silicon revision, flash/PSRAM
   configuration and tool versions. Check existing security state before
   choosing the [product settings](#6-decisions-before-provisioning).

   For an authorized inspection, enter ROM UART download mode using the carrier
   board's BOOT/reset procedure. Connecting or resetting can interrupt the
   running application; do not let unknown security-enabled firmware start.
   These commands do not write flash or eFuses and leave the chip without an
   automatic reset afterward:

   ```sh
   python -m esptool --chip esp32s3 --port "$PORT" \
     --before no_reset --after no_reset --no-stub get_security_info
   python -m espefuse --chip esp32s3 --port "$PORT" --before no_reset \
     summary SECURE_BOOT_EN SECURE_BOOT_KEY_REVOKE0 \
     SECURE_BOOT_KEY_REVOKE1 SECURE_BOOT_KEY_REVOKE2 \
     KEY_PURPOSE_0 KEY_PURPOSE_1 KEY_PURPOSE_2 \
     KEY_PURPOSE_3 KEY_PURPOSE_4 KEY_PURPOSE_5 \
     WR_DIS RD_DIS SPI_BOOT_CRYPT_CNT DIS_PAD_JTAG DIS_USB_JTAG \
     DIS_DOWNLOAD_MODE ENABLE_SECURITY_DOWNLOAD \
     --format json --file "$WORK/efuse-before.json"
   ```

   This selected summary is a starting inventory, not a complete policy audit.
   Check the remaining USB, download and protection fields needed by your
   procedure. Avoid dumping secret key blocks into logs. If the chip is already
   provisioned, stop and assess its existing policy rather than reusing the
   fresh-device template below.

2. **Create the signing pairs.** Generate the RSA boot key and P-256 application
   key on the controlled signing machine. Record the public fingerprints and
   vendor boot-key digest. The fixtures in
   [secret/](../../../secret/README.md) are public test keys, not product keys.

   For a software-key signing setup, create the keys once on the controlled
   machine. `mkdir` deliberately fails if this key directory already exists.
   Reuse approved keys for later releases; do not regenerate them for each build.
   Use your established HSM/offline process instead if it holds the keys.

   ```sh
   mkdir -p "$(dirname "$KEYDIR")"
   mkdir -m 700 "$KEYDIR"
   python -m espsecure generate_signing_key --version 2 --scheme rsa3072 \
     "$KEYDIR/boot-private.pem"
   openssl pkey -in "$KEYDIR/boot-private.pem" -pubout \
     -out "$KEYDIR/boot-public.pem"

   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
     -out "$KEYDIR/app-private.pem"
   openssl pkey -in "$KEYDIR/app-private.pem" -pubout \
     -out "$KEYDIR/app-public.pem"

   python -m espsecure digest_sbv2_public_key \
     --keyfile "$KEYDIR/boot-public.pem" \
     --output "$WORK/boot-public-digest.bin"
   openssl pkey -pubin -in "$KEYDIR/app-public.pem" -outform DER \
     | openssl dgst -sha256
   od -An -tx1 -v "$WORK/boot-public-digest.bin"
   ```

   OpenSSL's `genpkey` produces the PKCS#8 P-256 private PEM accepted by the
   SUF2 Python packer. The last two outputs identify different things: a
   fingerprint of the application public key and Espressif's boot-key digest.
   Do not replace the latter with a hash of the PEM file.

3. **Build and configure the demo.** Supply your public application key;
   private keys are used later for offline signing.

   ```sh
   tools/firmware/build.sh esp32s3 --no-sign -- \
     -DSUF2_PRODUCTION=ON \
     "-DSUF2_TRUSTED_KEYS=$KEY_ID:$KEYDIR/app-public.pem" \
     "-DSUF2_PRODUCT_NAME=$PRODUCT" \
     "-DSUF2_FAMILY_ID=$FAMILY" \
     -DSUF2_DECRYPTION_KEYS=
   ```

   Both projects use separate build caches. Review PSRAM and carrier-board
   settings with ESP-IDF, then rebuild. Keep the demo's required flash-layout
   settings unless the integration has been changed to support another layout:

   ```sh
   idf.py -C "$REPO/firmware/boards/esp32s3/suf2-boot" \
     -B "$REPO/build/esp32s3/suf2-boot" menuconfig
   idf.py -C "$REPO/firmware/boards/esp32s3/blink" \
     -B "$REPO/build/esp32s3/blink" menuconfig
   idf.py -C "$REPO/firmware/boards/esp32s3/suf2-boot" \
     -B "$REPO/build/esp32s3/suf2-boot" build
   idf.py -C "$REPO/firmware/boards/esp32s3/blink" \
     -B "$REPO/build/esp32s3/blink" build
   ```

   The defaults select octal PSRAM; other modules need their matching settings.
   The [board guide](../../../firmware/boards/esp32s3/README.md#custom-builds-and-source-guide)
   owns the build options and output layout.

4. **Package the demo images.** The packer accepts complete ESP-IDF BINs.
   First create the recovery package:

   ```sh
   tools/host/run_python.sh pack \
     --input "$REPO/build/esp32s3/suf2-boot/suf2_boot.bin" \
     --base 0x42000000 --output "$WORK/recovery.suf2" \
     --key "$KEYDIR/app-private.pem" --key-id "$KEY_ID" \
     --product "$PRODUCT" --family "$FAMILY" --creator suf2-firmware
   ```

   Keep that package for the future recovery-manifest integration; creating it
   does not install recovery or embed the manifest. Package the normal app
   independently:

   ```sh
   APP_BIN="$REPO/build/esp32s3/blink/blink.bin"
   tools/host/run_python.sh pack \
     --input "$APP_BIN" --base 0x42000000 --output "$WORK/app.suf2" \
     --key "$KEYDIR/app-private.pem" --key-id "$KEY_ID" \
     --product "$PRODUCT" --family "$FAMILY" --creator suf2-firmware
   sha256sum "$APP_BIN" "$WORK/app.suf2"
   ```

   For another app, build its ESP-IDF project and set `APP_BIN` to its final
   BIN. Do not feed ELF into SUF2's image converter, package a merged flash
   image, or use a physical partition offset. ESP-IDF's own ELF-to-native-BIN
   build step is expected. Choose a new output path for each release: the packer
   refuses to overwrite packages. It has no `verify` command; acceptance is
   checked by the receiver.

### Required integration work

**Stop here before secure provisioning.** The commands above build the demo,
not the protected chain. `SUF2_PRODUCTION=ON` rejects example provisioning
inputs; enabling hardware Secure Boot still triggers the configuration guard.
Keep that guard until these changes have been completed and reviewed:

- Add the [P-256-authenticated native loading path](#where-stock-esp-idf-needs-adaptation)
  for normal boot, recovery, fallback and wake/reset paths.
- Retain the exact signed recovery manifest in the RSA-signed loader and
  implement its [recovery checks](#authenticate-recovery-before-it-runs).
  No manifest-extraction/embedding build target exists today.
- Complete the [installation and handoff rules](#installing-an-update),
  including signed container/page coverage, durable state and storage access.
  Encryption, if selected, needs its own validated plaintext view.

Build the final recovery BIN, sign its manifest, then rebuild the loader with
that manifest and the public key before RSA-signing it. A recovery-byte change
requires a new manifest and loader release.

### Future provisioning command reference

This part is **not an execution order**. It applies only after the integration
and hardware qualification, using a fresh, authorized device with **no flash
encryption**. The device procedure determines flash/fuse order, reset points,
readback and final settings. An encrypted product needs a separate vendor
procedure.

The encrypted service branch is excluded, not merely awaiting hardware tests.
Adding it requires a separate design for producing compatible encrypted repair
artifacts and protecting the required secrets.

#### Sign the integrated loader

Take the integrated loader's final **unsigned native BIN**, containing the
public key and recovery manifest. The path below is a placeholder for that
artifact, not today's demo output. Sign only that BIN, never the merged
provisioning image:

```sh
BOOT_INPUT=/absolute/path/to/reviewed-suf2-bootloader-unsigned.bin
BOOT_SIGNED="$WORK/suf2-bootloader-signed.bin"
test -f "$BOOT_INPUT"
test ! -e "$BOOT_SIGNED"
python -m espsecure sign_data --version 2 \
  --keyfile "$KEYDIR/boot-private.pem" \
  --output "$BOOT_SIGNED" "$BOOT_INPUT"
python -m espsecure verify_signature --version 2 \
  --keyfile "$KEYDIR/boot-public.pem" "$BOOT_SIGNED"
python -m espsecure signature_info_v2 "$BOOT_SIGNED"
sha256sum "$BOOT_SIGNED" "$WORK/recovery.suf2"
```

Espressif's signing tool adds the native boot signature/padding. Include
that final size in the loader partition check. Offline RSA verification
does not prove that ROM, SUF2 or recovery will enforce the intended policy.

#### Review and qualify the device procedure

Follow the [shared safety gate](README.md#provisioning-safety-gate) and vendor
sequencing. The procedure must cover artifact placement, RSA digest allocation,
Secure Boot enablement, unused digest slots, protection and the final
download/debug settings. Include expected readback, stop conditions and
failure/service handling. Treat a security-enabled first boot as an irreversible
provisioning operation.

Inspect the installed tools' command syntax without touching hardware:

```sh
python -m esptool write_flash --help
python -m espefuse --chip esp32s3 burn_key_digest --help
python -m espefuse --chip esp32s3 burn_efuse --help
```

Decide whether the integration provisions on first boot or the manufacturing
operator provisions manually. Do not combine the two by accident. Program and
protect any required secret keys before Secure Boot locks out later
read-protection changes.

Qualify the exact artifact set and final settings against
[section 8](#8-intended-acceptance-checks) on authorized development hardware.
Extend the [hardware plan](../../tests/esp32s3-hardware-test-plan.md) and record
observations, including the retained ROM UART service path. Help output, dry
runs and library checks cannot establish these hardware outcomes.

#### Flash the approved artifacts

Supply the reviewed partition table, the exact recovery BIN bound to the loader's
manifest, and their approved physical offsets. No offset defaults are supplied
because the final signed layout may change. Keep the target in ROM download
mode and suppress automatic resets:

```sh
: "${PARTITION_BIN:?Set the reviewed partition-table BIN path}"
: "${RECOVERY_BIN:?Set the recovery BIN authenticated by the loader}"
: "${TABLE_OFFSET:?Set the approved physical partition-table offset}"
: "${RECOVERY_OFFSET:?Set the approved physical recovery offset}"
test -f "$BOOT_SIGNED"
test -f "$PARTITION_BIN"
test -f "$RECOVERY_BIN"
python -m esptool --chip esp32s3 --port "$PORT" \
  --before no_reset --after no_reset --no-stub write_flash \
  --flash_mode keep --flash_freq keep --flash_size keep \
  0x0 "$BOOT_SIGNED" \
  "$TABLE_OFFSET" "$PARTITION_BIN" "$RECOVERY_OFFSET" "$RECOVERY_BIN"
```

`keep` avoids rewriting the signed bootloader's flash-header parameters.
The board procedure must also account for initial META/application state,
NVS/PHY initialization and all other required regions; this three-file example
is not a complete factory image. Never replace it with blink's printed
`idf.py flash` command or today's unsigned merged demo image.

#### Provision the boot key

Select an unused key block and digest purpose from the reviewed allocation.
This command takes the RSA **public PEM**, computes the vendor digest and burns
it; do not pass the digest BIN as its key argument:

```sh
: "${BOOT_KEY_BLOCK:?Set the approved unused BLOCK_KEYn}"
: "${BOOT_DIGEST_PURPOSE:?Set the approved SECURE_BOOT_DIGESTn}"
python -m espefuse --chip esp32s3 --port "$PORT" --before no_reset \
  burn_key_digest "$BOOT_KEY_BLOCK" "$KEYDIR/boot-public.pem" \
  "$BOOT_DIGEST_PURPOSE"
python -m espefuse --chip esp32s3 --port "$PORT" --before no_reset \
  summary "$BOOT_KEY_BLOCK" WR_DIS RD_DIS
```

This permanently programs and write-protects the digest block and purpose.
The public digest must remain readable. Compare the result with
`boot-public-digest.bin` and check the complete protection/purpose state.
The P-256 application public key is embedded in SUF2, not burned into a
native RSA digest slot.

#### Enable enforcement and apply the final policy

If the approved procedure uses manual Secure Boot enablement, its command is:

```sh
python -m espefuse --chip esp32s3 --port "$PORT" --before no_reset \
  burn_efuse SECURE_BOOT_EN 1
```

**That write is irreversible and is not the whole provisioning policy.**
Before it, resolve key readability/protection, unused digest slots, secret-key
sequencing and a bootable signed artifact set. Final debug, ROM-download,
direct-boot and USB restrictions depend on the product. For this guide's service
path, retain Secure UART Download mode; disabling UART download would prevent
loader/key maintenance. Apply each reviewed field/value explicitly, retaining
the tool's confirmation prompts:

```sh
: "${APPROVED_EFUSE_FIELD:?Set one field from the approved device procedure}"
: "${APPROVED_EFUSE_VALUE:?Set its approved value}"
python -m espefuse --chip esp32s3 --port "$PORT" --before no_reset \
  burn_efuse "$APPROVED_EFUSE_FIELD" "$APPROVED_EFUSE_VALUE"
```

Do not use `--force`, `--force-write-always`, `--do-not-confirm`, or an automated
burn loop. Secure UART Download mode restricts available commands, including full
eFuse inspection; schedule required readback before those restrictions take
effect. Reset only at the procedure's approved point and confirm signed SUF2,
authenticated recovery and signed-app boot under the final restrictions.

#### Install normal application updates

Use authenticated SUF2BOOT for application updates. Loader, recovery and P-256
trust changes use the separate
[ROM UART service operation](#changing-the-application-key-or-recovery-image);
the fresh-device commands above are not a maintenance recipe.

With the intended board's authenticated **SUF2BOOT** drive mounted, preview
the transfer before running it:

```sh
tools/firmware/flash.sh esp32s3 --app-only "$WORK/app.suf2" --dry-run
tools/firmware/flash.sh esp32s3 --app-only "$WORK/app.suf2"
```

Confirm the selected drive belongs to the authorized target. A successful file
copy is not proof of installation: inspect SUF2 status/UART output, then verify
the expected app starts after reboot. Do not serial-flash a replacement app to
bypass package authorization.

Here, "all applications signed" covers images started by the approved boot
chain, including recovery. Runtime execution and write-access controls are
separate requirements; see [threat-model coverage](#9-threat-model-coverage-and-remaining-gaps).

## 8. Intended acceptance checks

Use these outcomes alongside the [shared checks](README.md#validation-and-evidence)
when assessing the design. These are acceptance criteria, not recorded test
results.

### Which images can start?

- ROM rejects wrong-key or modified second stages. The second stage rejects
  modified recovery before execution. Record the service outcome when either
  cannot run.
- A P-256-authorized application with no native RSA signature is accepted only
  after commit and all container/memory checks pass. Wrong P-256 keys, targets,
  modified bytes and malformed native containers are rejected.
- Container boundaries and receiver limits are enforced. Native
  application reads and executable bytes stay within the signed container.
  Disallowed segment destinations, mappings and entry points are rejected,
  including page mappings that expose unauthenticated executable bytes.
- A P-256 app signature cannot authorize a replacement second stage to ROM.
  Conversely, a native RSA application signature alone cannot satisfy SUF2
  application authorization.
- Recovery is checked against its embedded P-256-signed manifest before every
  start. Wrong-key, modified and substituted normal-application recovery images
  are rejected; ordinary updates cannot alter the recovery image or manifest.

### What happens if installation is interrupted?

- Uncommitted, partial and torn/ambiguous records prevent boot, even with a
  correctly signed image. Every boot still checks the retained manifest and
  installed image.
- Fail destination invalidation before application writes. Confirm the original
  image is unchanged; it can boot only with a valid commit and successful boot
  checks. Torn invalidation state must enter recovery.
- Interrupt destination invalidation, image writes, manifest retention and
  commit. Recovery must remain intact and the destination ineligible.
  Resumption needs a re-authenticated complete candidate or a fresh transfer.
- Application updates leave loader, partition-table, recovery and trust-policy
  storage untouched. If runtime compromise is in scope, assess writes from a
  running application separately.

### Can the user get back to recovery?

- With a valid app installed, a qualified BOOT hold/release followed by restart
  enters recovery without starting the app again. Check one-shot clearing and
  GPIO0 held through reset.
- If the dedicated recovery input is fitted, holding it through power-on or
  independent reset must select authenticated recovery with a hung app and no
  app cooperation. Check debounce and sampling, keep GPIO0 in normal flash-boot
  state, and confirm a released button preserves normal boot and RTC requests.
  Holding the button must not make invalid recovery executable.
- Native USB recovery works with no eligible app under the shipped
  download/debug restrictions. If flash encryption is chosen, repeat
  installation, hashing and interruption checks using encrypted storage's
  plaintext view.
- For the unencrypted service profile, qualify the separate USB-to-UART ROM
  route under final policy: arbitrary downloaded code cannot run, wrong-key
  loaders fail flash boot, and a matching signed pair can be restored after
  interrupted maintenance. Repeat with a changed P-256 key and confirm old-key
  apps are rejected before installing the new-key app through SUF2BOOT.

Extend the [hardware test plan](../../tests/esp32s3-hardware-test-plan.md) when
the integration is ready. Existing unprovisioned demo tests do not qualify this
protected chain.

## 9. Threat-model coverage and remaining gaps

The [threat model](../../reference/threat-model.md) covers more than signed
boot. This summary separates the boot/update requirements from other product
controls, using its objective and threat IDs. The
[SUF2 security design](../../security/security-design.md#how-each-threat-is-treated)
owns the detailed threat-by-threat response.

### Which objectives does the design address?

"Designed" means a requirement is stated; "Conditional" needs product controls;
"Partial" covers only part of the goal. These are **design-coverage labels, not
verified compliance or test results**.

**Boot and update requirements**

| Objective (related threats) | Coverage | Response or remaining limit |
| --- | --- | --- |
| O1 Authenticity (U1, K1, K2, K6, K7) | Designed | RSA authorizes SUF2; P-256 authorizes apps and recovery on every execution path. Signing authority must remain protected. |
| O2 Integrity (U2-U4, U8, U13, P1, P3, P8) | Designed | Verify exact stored bytes and retained metadata; preserve them through commit and handoff. |
| O3 Applicability (U6, H3, U10) | Designed | Assess boot-key scope; enforce configured app targets, storage bounds, native memory destinations and entry points. |
| O8 Safe installation (U8, U13, P5, P8) | Designed | After durable invalidation, require a complete verified commit. Recovery survives app writes; the old app may be lost. |
| O9 Receiver robustness (U5, U12, U13) | Partial | Bounded input handling needs parser, crypto, USB, command and storage assessment. |
| O10 Root protection (U10, P2, P9-P12) | Conditional | Protect provisioned policy and all entry paths, including retained Secure UART Download mode. |
| O12 Availability (U7, H4, X1, P5, P6, P13) | Partial | Recovery and unencrypted UART service cover different failures; watchdogs, abuse limits and flash endurance remain product work. |

**Other product controls**

| Objective (related threats) | Coverage | Response or remaining limit |
| --- | --- | --- |
| O4 Freshness (H2, P11, P14) | Release-side support | Signed `security_version` supports manual release comparisons; device-enforced rollback prevention remains a separate platform policy. |
| O5 Key lifecycle (K8, K9, P14) | Partial | Native RSA revocation and single-device P-256 replacement; fleet lifecycle management and rollback-safe retirement need separate design. |
| O6 Transit confidentiality (H6, K4, K5, U11) | Optional, partial | Protects selected delivery content only; enforce encryption and producer salt/key policies, and assess metadata leakage and side channels. |
| O7 Stored-firmware confidentiality (P4) | Optional | Reference profile leaves external SPI flash plaintext. Flash encryption needs separate key/storage protection and service design. |
| O11 Runtime containment (X2, X3) | Not supplied | Add application write/execution controls if compromised apps must not subvert later boot decisions. |
| O13 Device-secret confidentiality (U9, U11, K4, P7) | Conditional | Assess software access, logs, interfaces and side channels. Laboratory extraction resistance is not claimed. |
| O14 Host-tool robustness (H5) | External | Assess packaging tools, signing environments and release systems separately. |

The [signed security version](../../spec/suf2-specification.md#63-signed-security-version)
gives the release team an authenticated value to compare with approved product
release records. During packaging, review the proposed value against that
baseline and supply the chosen value with `--security-version`. This manual
control can reduce accidental release downgrades.

An attacker can still replay an older correctly signed package after a newer
release. Full O4 enforcement needs a device-protected minimum version and safe
advancement rules, checks after authentication during installation and boot,
and interruption/recovery rules. The signed field supplies policy input;
packaging-time comparison alone does not enforce that device minimum.

A stolen signing key or compromised release process can authorize malicious
firmware (K1, K2). Manufacturing must establish the correct product keys,
identity and settings, reject public demo keys, and retain readback evidence
(K3, P10).

The service design allows an individual device to change P-256 trust by
replacing its RSA-authorized loader/recovery pair. It defines no fleet-wide
rollout or trust-state confirmation mechanism. Even on one device, it does not
enforce retirement across all releases: an older RSA-signed loader can restore
older P-256 trust unless the product prevents that rollback.

### What is still missing before a verified-boot claim?

Complete the integration identified under
[current demo compatibility](#current-demo-compatibility), then resolve:

- **Boot paths and write access.** Account for every writer of flash, RAM,
  mappings and policy, and show that checked bytes survive through handoff.
- **Service under final restrictions.** Qualify the unencrypted USB-to-UART
  repair route for paired releases and interrupted writes. Decide how signing-key
  loss or permanent service lockout affects repair.
- **Remaining risks and evidence.** Select the additional product controls
  above and execute the [acceptance checks](#8-intended-acceptance-checks) for
  the exact configuration. Parser/resource and host-tool evidence retain
  their separate scopes.

Before using the term "verified boot", assess all eight
[trust-chain requirements](../../reference/trust-chain.md#2-requirements-for-a-verified-boot-claim)
for the selected attacker capabilities. Record unresolved objectives as gaps
or accepted risks rather than marking the whole threat model compliant.

The [support and validation page](../../project/support-and-validation.md)
owns existing evidence and its limits. It does not establish this proposed
protected chain, full SUF2 conformance or independent security review.

## 10. References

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

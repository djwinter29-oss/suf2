# ESP32-S3 boot-chain recommendations

This guide describes a proposed ESP32-S3 secure-boot integration and what you would still need to build to get
there from the demo. Read it if you are adapting the SUF2 demo for a product.

> In one line: the demo builds and packages today, the protected chain is a design with integration work still
> missing, and provisioning it permanently changes the chip.

### At a glance

In short: ROM trusts the SUF2 bootloader through an RSA signature, and SUF2 trusts applications and recovery
through a P-256 signature. "Second-stage bootloader" always means SUF2, with no default IDF loader in front of it.

The reference profile keeps flash unencrypted and keeps ROM UART service so you can repair a broken loader. If you
need flash encryption, that is a separate design. The [current demo](#current-demo-compatibility) enables neither
hardware secure boot nor flash encryption, and provisioning a real device needs a device-specific procedure that
you have approved.

| Term | Meaning in this guide |
| --- | --- |
| `K_boot` | The RSA-3072 key. ROM checks the SUF2 loader against its digest in eFuse. |
| `K_app` | The P-256 key. SUF2 checks applications and recovery with it. |
| Native image | An ESP-IDF-format BIN, which is what ROM and IDF load. It is not a SUF2 package. |
| Execution-window base | `0x42000000`, the address an application is signed at. It is not a flash offset. |

General rules live in the [trust-chain guide](../../reference/trust-chain.md), the
[SUF2 specification](../../spec/suf2-specification.md) and the [security design](../../security/security-design.md).
This page covers what is different on ESP32-S3. The [board guide](../../../firmware/boards/esp32s3/README.md) owns
the demo layout and the ordinary build and install steps.

Where to start:

- Evaluating the design: read [section 4](#4-suf2-as-the-esp32-s3-second-stage-bootloader) and
  [section 5](#5-recovery-behavior).
- Trying the demo: go to [goal 1](#goal-1-try-the-demo) in section 7.
- Planning a product: read [goal 2](#goal-2-finish-the-integration-work) and
  [section 6](#6-decisions-before-provisioning).
- Provisioning a device: read [goal 3](#goal-3-provision-a-device-irreversible), but only after goal 2 is done.

## 1. ESP32-S3 security architecture

### Secure Boot V2: trust from reset

ROM loads the native SUF2 bootloader from physical flash `0x0`. Secure Boot V2
checks its RSA-3072/RSA-PSS signature against an authorized, non-revoked public-key
digest in eFuse. The public key and signature are in the appended native
signature block, not a key partition. Once Secure Boot is on, a loader signed by any other key is refused, even if
it is a perfectly good build.

Use the [vendor digest and signing construction](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/security/secure-boot-v2.html),
not a hash of PEM contents. SUF2's embedded P-256 public key authorizes
applications and recovery. Stock IDF instead expects RSA-signed applications;
the [custom loading path](#where-stock-esp-idf-needs-adaptation) reconciles that
difference.

### Flash encryption and alternate entry paths

In the reference profile, SUF2, recovery and the application are plaintext in
external SPI flash. Physical readout can expose the images and any embedded
transit key. A physically secured device can still benefit from SUF2 delivery
confidentiality, provided software access to the key is also controlled.
A leaked transit key gives an attacker no signing authority; see the
[encryption and authorization distinction](../../security/security-design.md#security-implications-for-integrators).

ESP32-S3 [hardware flash encryption](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/security/flash-encryption.html)
uses XTS-AES with eFuse-held secrets. It protects storage but changes programming
and repair requirements; that service branch is outside this profile.

Secure Boot or flash encryption disables ROM USB-OTG download according to the
vendor guide. Native USB SUF2BOOT uses the recovery application's separate stack
and needs qualification under the final settings. Review UART download, ROM USB,
JTAG and direct-boot policy separately.

## 2. eFuse policy and key storage

eFuses live on-chip in one-time-programmable storage. Programming a bit from
zero to one cannot be undone, and the settings survive an external-flash erase.

```mermaid
flowchart LR
    accTitle: eFuse mechanisms and external flash
    accDescr {
        Native boot trust supplies ROM RSA verification. Encryption keys and
        state supply hardware flash decryption. Access settings determine
        permitted service entry paths. External flash holds images and
        signatures. These connections do not specify a programming order.
    }
    subgraph Fuses["On-chip eFuses"]
        NativeTrust["Public boot-key digests<br/>enablement and revocation"]
        Encryption["Secret XTS-AES keys<br/>encryption state"]
        Access["Download and debug restrictions"]
    end
    NativeTrust --> Verify["ROM RSA verification<br/>of SUF2"]
    Encryption --> XTS["Hardware flash decryption"]
    Access --> Entry["Permitted service entry paths"]
    Flash[("External flash<br/>native images, signatures, data")]
    Flash -.-> Verify
    Flash --- XTS
```

Native trust supplies ROM verification, encryption settings control flash
decryption, and access settings restrict service entry. This mechanism map is
not a programming order. For example, erasing the external flash wipes your images but leaves every eFuse setting
in place, so a wrong eFuse choice survives a reflash.

ESP32-S3 has six 256-bit key blocks, `BLOCK_KEY0` through `BLOCK_KEY5`, with
assigned key purposes. Secure Boot V2 supports up to three logical trusted
digest slots. The [eFuse manager guide](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/api-reference/system/efuse.html)
states that `BLOCK_KEY5` cannot hold a flash-encryption key because of a
hardware erratum. Confirm the silicon revision and applicable errata before
allocating blocks.

The [ESP32-S3 eFuse field table](https://raw.githubusercontent.com/espressif/esp-idf/v5.5.6/components/efuse/esp32s3/esp_efuse_table.csv)
provides the exact field names used below.

| Policy | Fields or purpose | Question to answer |
| --- | --- | --- |
| Secure-boot enablement | `SECURE_BOOT_EN` | When does ROM enforcement become permanent? |
| Native trust | `BLOCK_KEYn`, `KEY_PURPOSE_n` with `SECURE_BOOT_DIGEST0/1/2` | Which native signing keys will the device accept? |
| Native-key revocation | `SECURE_BOOT_KEY_REVOKE0`, `SECURE_BOOT_KEY_REVOKE1`, `SECURE_BOOT_KEY_REVOKE2`, `SECURE_BOOT_AGGRESSIVE_REVOKE` | Which slots stay usable, and does aggressive revocation fit your service policy? |
| Flash encryption | XTS-AES key purposes, `SPI_BOOT_CRYPT_CNT` | Which blocks hold the keys, in which mode, and how are they protected? |
| Read and write protection | `RD_DIS`, `WR_DIS` and field-specific controls | Which fields must stay readable, and which must no longer change? |
| Download and debug access | UART, download cache/encryption and JTAG controls | Which service routes are still open under the final policy? |

Write-protect boot-key digests and their purposes, but keep the public digests
readable; read protection can prevent boot. Hardware encryption secrets need
read and write protection while still allowing hardware use. Keep software SUF2 transit keys
in separate storage.

IDF normally revokes unused native-digest slots. If reserving future RSA trust,
define who can program and protect those slots before leaving them available.
Secure Boot normally prevents later read-protection changes, so protect any
required secrets first. A security-enabled first boot can itself provision
eFuses irreversibly.

## 3. ESP-IDF flash map and image placement

SUF2 remains at the fixed primary bootloader offset `0x0`. The demo relocates
the partition table and reserves recovery, signed metadata and one application
slot instead of standard A/B OTA storage. Use the
[board flash layout](../../../firmware/boards/esp32s3/README.md#default-flash-segments),
[partition table](../../../firmware/boards/esp32s3/config/partitions.csv) and
[SDK defaults](../../../firmware/boards/esp32s3/config/sdkconfig.defaults), not
IDF's default factory-app map.

For example, the embedded recovery manifest makes the loader a little bigger, so check the signed result still fits
before the next region starts. Size the final RSA-signed loader, including padding, signature storage and the
embedded recovery manifest, against that layout. Check application alignment
and partition bounds using the [IDF rules](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/api-guides/partition-tables.html).
The partition-table checksum only detects damage, so the authenticated loader
must enforce its permitted layout.

Sign applications at the execution-window address, not at their physical partition offset. Package the
complete native BIN using the [execution-window profile](../../../firmware/boards/esp32s3/README.md#application-signing-address-is-not-a-flash-offset).

## 4. SUF2 as the ESP32-S3 second-stage bootloader

### What SUF2 changes

In plain terms: ROM checks the loader with an RSA key. The loader then checks everything else with a P-256 key and
chooses between the app and recovery. Nothing runs unless it passed its check.

SUF2 replaces IDF's second-stage entry and boot-selection policy, while reusing
its hardware initialization, native-image loading, mapping and handoff services.
Ship it as a ROM-compatible native bootloader with a Secure Boot V2 signature, because ROM can't read a raw SUF2
package.

### Two keys, two signing roles

| Image | Authorization in this integration |
| --- | --- |
| Native SUF2 second stage | RSA `K_boot`, authorized by its eFuse digest; ROM verifies it. |
| Normal and recovery applications | P-256 `K_app`, embedded in the authenticated loader and recovery; SUF2 verifies their manifests and images. |

```mermaid
flowchart LR
    accTitle: Who signs what, and who checks it
    accDescr {
        K_boot, an RSA key, signs the native SUF2 bootloader, and ROM checks
        it against the eFuse digest. K_app, a P-256 key, signs applications
        and recovery, and SUF2 checks them. An application key cannot
        authorize a loader.
    }
    Kboot["K_boot (RSA)"] -->|signs| Native["SUF2 bootloader"]
    ROMc["ROM + eFuse digest"] -->|checks| Native
    Kapp["K_app (P-256)"] -->|signs| App["Application and recovery"]
    Native -->|checks| App
```

Picture a blink app: each release is signed with `K_app` and SUF2 installs it after checking that signature. To
change `K_app`, you build and RSA-sign a new loader, and ROM has to accept it. A leaked `K_app` can sign
applications but never a loader.

Applications need no native RSA signature, and `K_app` takes no RSA eFuse digest slot. The role names are only
labels here, not configured SUF2 key IDs.
Use the [SUF2 signing construction](../../spec/suf2-specification.md#7-cryptographic-construction).

Use a product-specific `K_boot` by default. ROM checks the RSA key and image,
not the SUF2 product name. Sharing a boot key across products broadens which
loaders their devices may accept; the later application-target checks cannot
narrow ROM's loader authorization. Any shared RSA root needs an explicit
cross-product authorization assessment.

### Authenticate recovery before it runs

Build recovery, P-256-sign its manifest, and embed that exact manifest in SUF2
before RSA-signing the loader. Verify recovery against it before every start.
The authenticated loader fixes recovery's mappings and ranges separately from the
normal app slot; only the recovery image itself is accepted as recovery.

Ordinary updates only touch the application slot. The loader, recovery, embedded manifest and trust policy change
only through a service release. Changing recovery bytes requires a matching manifest and new RSA-signed
loader release. Today's demo doesn't have this manifest integration yet.

### Changing the application key or recovery image

For example, say you lose `K_app` the week after launch. You build recovery with a new public key, sign its
manifest, put both in a new RSA-signed loader, and install that through ROM UART on each device you can reach.
Apps signed with the new key then install, and old-key apps stop being accepted.

In short, the new recovery image, its signed manifest and the new public key ship together in one replacement
RSA-signed loader, as a single service release. `K_boot` and its eFuse digest stay the same, so the RSA authority
still controls application trust and you don't repeat the initial eFuse provisioning.

Use ROM UART download through a USB-to-UART bridge, not native USB SUF2BOOT.
The carrier may expose these through separate connectors.

Keep the vendor's Secure UART Download mode if this service path is
required. It permits basic flash writes but blocks arbitrary downloaded code
from executing; Espressif tools need `--no-stub` in that mode. ROM still checks
the RSA-signed loader on flash boot, and SUF2 checks applications and recovery.
See the [UART download policy](https://docs.espressif.com/projects/esp-idf/en/v5.5.6/esp32s3/security/security.html#uart-download-mode).

Replacement is a service operation with downtime, and the two parts aren't swapped atomically. If the pair is
incomplete or mismatched, you may lose SUF2BOOT. Before starting, test ROM UART restoration under the final policy
and keep the complete signed repair release. Once the matching replacement is in, new-key applications install and
old-key applications are rejected, provided you removed the old trust.

This replaces a key on one device; it is not fleet key management. Per-device UART service is impractical for a
large or remote fleet, so rollout, trust-state tracking and coordinated recovery need another design.
Retiring the old key for good also depends on the [rollback protections discussed below](#9-threat-model-coverage-and-remaining-gaps).

If you disable UART download, you lose this replacement and repair route. Immutable ROM and a loader that never
writes itself also can't stop some other writer from damaging flash.

### Where stock ESP-IDF needs adaptation

In plain terms: IDF expects RSA-signed applications, so the loader needs a P-256 check in that spot.

Replace IDF's RSA application-authorization path with mandatory SUF2 P-256
verification, retaining native length, segment and mapping checks. Cover
normal, recovery, fallback and wake and reset paths; pass only the authorized
partition to IDF's loader. On failure it goes to recovery, never back to the rejected application.
Make IDF's security startup agree with this policy. Keep the demo guard, and leave the validation-skip options
off until the policy is in place.

### When an application may boot

Apply the [SUF2 commit and every-boot requirements](../../spec/suf2-specification.md#9-final-and-boot-verification)
to the complete native BIN, including headers, segments and required padding.
Finish the BIN before P-256 packaging, and leave it untouched afterward.

ESP32-S3 adds native parsing and MMU checks: segment destinations, mappings and
entry points must fit permitted application memory.

Executable pages should only ever show bytes the signature
covers, so add any required padding before signing or reject the image. Verify the installed plaintext view and
preserve the checked bytes and mappings through handoff.

This is the board's experimental native-container profile, not flat-image
conformance. In short, a failed application check sends the device to recovery, and a failed recovery check runs
nothing. The diagram shows the full decision:

```mermaid
flowchart TD
    accTitle: Application and recovery boot decisions
    accDescr {
        ROM rejection prevents SUF2 from running. After ROM acceptance, a
        recovery request leads to recovery verification. Otherwise, a valid
        application commit, SUF2 verification and native checks lead to the
        application. An invalid commit or failed application check leads to
        recovery verification. Recovery runs only if its checks pass;
        otherwise it is rejected.
    }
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

After ROM accepts SUF2, a recovery request leads to recovery
verification first, and nothing unchecked runs. Without a request, the application
needs a valid commit, successful SUF2 verification and successful native
checks. Invalid or ambiguous saved state, or a failed application check, leads
to recovery verification instead. Recovery runs only if its own checks pass;
otherwise it is rejected. If ROM rejects SUF2, neither application path runs.

### Installing an update

In plain terms: recovery checks the whole new app before it touches the slot, and once it starts erasing, the old
app is gone.

Recovery verifies the complete PSRAM-buffered candidate and its native
container before copying it into the single application slot. Apply the
[commit requirements](../../spec/suf2-specification.md#91-candidate-verification-and-commit):
durable invalidation precedes application writes, and installed plaintext and
native-container checks precede commit. Failed invalidation leaves application
bytes unchanged; an old app is eligible only with a valid commit and boot checks.

Say you send a 200 KB app. Recovery holds the whole package in PSRAM and checks it, marks the old app invalid, and
only then erases and writes the slot. If power drops after the invalidation, the old app is gone and you resend.

Keep the accepted PSRAM candidate and mapping unchanged during copying.
Application writes must leave the loader, partition table and recovery intact.
Once erasing begins, the old app may be lost; preserving it needs another storage
strategy. Recovery must remain usable, and failures must be reported.

After power loss, PSRAM may no longer hold a complete candidate. Use a fresh
transfer unless saved data meets the
[authenticated resumption rules](../../spec/suf2-specification.md#83-storage-and-recovery-choices).
Encrypted storage, if designed separately, needs compatible plaintext-view
access for installation and boot verification, with keys distinct from SUF2
transit encryption.

## 5. Recovery behavior

In plain terms: if the app is bad or missing, the device falls back to USB recovery. If recovery or the loader itself
is damaged, only the ROM UART can save it, so keep that route open and tested.

For the unencrypted reference profile, SUF2BOOT and ROM UART service cover different failures:

| Condition | What happens | What it means for you |
| --- | --- | --- |
| App invalid, absent or uncommitted | The loader checks recovery and enters it. | You can still reach SUF2BOOT while the loader, recovery image and hardware are intact. |
| Power loss during installation or commit | Half-written state is never booted, and saved work is checked first. | The old app may be gone, so you may need to send a fresh package. |
| Recovery image invalid | It is never run. | You need ROM UART repair; without it there is no guaranteed way back. |
| Second stage rejected by ROM | SUF2 never starts. | Only ROM UART service can repair it. |
| Loader and recovery replacement interrupted | Incomplete or mismatched artifacts are rejected. | SUF2BOOT may be gone until you restore the signed service release. |
| App hangs | Reset and recovery selection must not depend on the app. | You only get this if you add those controls, such as the button below. |

For example: you copy a new package and power drops halfway. The old app may already be gone, so the device stays
in recovery, refuses to boot the partial data, and waits for you to send the complete package again. If the loader
itself was being replaced, SUF2BOOT is unavailable and you need ROM UART service with a signed release.

An optional hardware change is a dedicated recovery button. Hold it while
using an independent reset control or cycling power to request SUF2 recovery,
even if the application has hung. Keep GPIO0 BOOT released, and release the
dedicated button once SUF2BOOT appears. SUF2 already runs on normal flash boot;
the button selects its recovery application, not the ROM downloader. Pressing
the button alone need not reset the device.

This needs both circuit work and a demo change:

1. Choose an exposed, unused, non-strapping GPIO using the exact board and
   module schematics. Keep it clear of flash, PSRAM, native USB and required
   UART service connections. For an active-low button, use a suitable pull-up
   to the board's 3.3 V I/O supply and a momentary switch to ground; a floating input would
   request recovery at random. Keep the existing GPIO0 BOOT control separate for ROM
   download service.
2. Update the SUF2 second stage to configure and sample that board-specific
   input before normal application selection. Use a bounded debounce window.
   A stable held button requests authenticated recovery without application
   cooperation or an RTC request. A stable released button preserves normal
   application selection and the existing one-shot RTC recovery request.

If the input is still unstable when that window ends, select authenticated
recovery and report a recovery-input fault through the boot diagnostics.
Stop sampling at the deadline instead of waiting for release or extending the window.
A stuck-asserted input selects recovery on every reset; normal application
boot remains unavailable until the button is released or the fault is repaired.

The button only selects recovery. ROM rejection and the
[recovery checks](#authenticate-recovery-before-it-runs) still apply.

To leave recovery without installing an update, wait until no installation is
in progress, release the dedicated button and reset normally with GPIO0 BOOT
released. Releasing the button isn't enough; reset the device as well. The existing application starts only
if its commit and normal boot checks pass.

### Returning to recovery from a running app

The [C blink implementation](../../../firmware/boards/esp32s3/blink/main/blink.c)
debounces BOOT, requires a one-second hold and release, then calls
`suf2_esp32_set_update_request()` and `esp_restart()`. GPIO0 is a strapping pin:
holding it through reset can select ROM download rather than SUF2 flash boot.
The second stage consumes and clears the one-shot request before authenticating
recovery. The
[RTC helper](../../../firmware/boards/esp32s3/suf2-boot/src/boot/update_request.h)
defines the shared reservation and request format, which both images must use.

The RTC request can be lost on power removal. This app-assisted path cannot
recover a hung app without cooperation; use the independent reset-time input
for that case. Both requests leave trusted keys and package acceptance as they were.

### Current demo compatibility

The C demo has a [replacement second stage](../../../firmware/boards/esp32s3/suf2-boot/boot/main/boot_select.c),
configurable P-256 trust and BOOT/RTC-requested recovery. The
[shared CMake configuration](../../../firmware/boards/esp32s3/suf2_esp32s3.cmake)
rejects hardware Secure Boot and flash encryption. The protected native-loading
path, embedded recovery-manifest verification and dedicated GPIO input still
need the [integration work below](#goal-2-finish-the-integration-work).

`SUF2_TRUSTED_KEYS` configures public trust; native RSA signing needs separate
IDF settings. Existing unprovisioned demo evidence does not qualify this
protected chain. Assess C and Rust integrations separately.

## 6. Decisions before provisioning

Use the [shared safety gate](../../security/platform-security-considerations.md#provisioning-safety-gate) and
[product security worksheet](../../security/platform-security-considerations.md).
For this ESP32-S3 profile, write down an answer to each of these before you provision:

| Question | Your answer |
| --- | --- |
| Which exact module and revision, flash and PSRAM mode, and native USB and UART wiring? | |
| Which product-specific RSA key, eFuse allocation and protection, and what happens to unused digest slots? | |
| What is the final signed loader and recovery layout, and which native application mappings are allowed? | |
| Which independent reset and recovery controls exist, if you promise hung-app recovery? | |
| Do you keep Secure UART Download, and what are the final JTAG, direct-boot and USB restrictions? | |

Choose manual or IDF first-boot provisioning deliberately. A security-enabled
first boot can burn eFuses, so flashing and resetting it needs provisioning
authorization, not just permission to build.

## 7. From the demo to a secured ESP32-S3

This section is organised by what you want to do, in the order the risk grows. Only goal 1 is something you can run
today. Goal 3 is a command reference for a device procedure you still have to write and qualify, and its last
steps cannot be undone.

| Goal | What you get | Can you undo it? | Needs |
| --- | --- | --- | --- |
| [1. Try the demo](#goal-1-try-the-demo) | Demo images built, packaged and inspected. | Yes: no flash or eFuse writes. | A board, OpenSSL, the pinned toolchain |
| [2. Finish the integration](#goal-2-finish-the-integration-work) | The design work the demo lacks. | Yes: no commands. | Engineering time |
| [3. Provision a device](#goal-3-provision-a-device-irreversible) | Signed loader, flash layout and eFuse policy. | **No, from step 3.4.** | A spare, authorized board; goal 2 done; an approved procedure |
| [4. Update applications](#goal-4-update-applications-after-provisioning) | A new signed app through SUF2BOOT. | Yes: the loader stays untouched. | A provisioned device |

The acceptance rules are in [section 4](#4-suf2-as-the-esp32-s3-second-stage-bootloader).

Check the carrier board's wiring to find the right connection. The two interfaces have different jobs in the
proposed protected device:

| Interface | Use |
| --- | --- |
| Native USB-OTG | Normal application updates through SUF2BOOT while authenticated recovery is running. |
| USB-to-UART bridge | ROM service for signed loader and recovery releases and key changes, while final device policy permits it. |

Connector count and labels depend on the carrier board.

Commands use Bash on Linux, from the repository root. Run them one at a time instead of pasting the whole section,
because resetting, flashing and fuse programming each need authorization for the specific target. The Espressif
examples use the underscore command names accepted by esptool 4.14.0 in the local ESP-IDF environment; check help
if your SDK installs another version.

### Goal 1: Try the demo

You need a Linux shell, OpenSSL, network access to fetch the pinned ESP-IDF and dependencies, and an ESP32-S3 board
for step 1.2 only. The first run downloads the toolchain, so allow some time. Nothing in this goal writes to the
board, and you can stop after any step.

Install the [board guide's host prerequisites](../../../firmware/boards/esp32s3/README.md#1-build-the-two-images)
and OpenSSL first. These examples are for the C demo; they do not configure
the separate Rust integration.

#### 1.1 Fetch dependencies and set up the shell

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

#### 1.2 Inspect the board (read-only)

Record the module, silicon revision, flash/PSRAM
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

#### 1.3 Create the signing keys

> [!CAUTION]
> **Keep `boot-private.pem` secret and backed up offline.** Once you burn its digest in step 3.4, only this key can
> sign a replacement loader, and the burn cannot be undone. Use throwaway keys for demos, never the public
> `secret/` fixtures for a product, and never commit a private key.

Generate the RSA boot key and P-256 application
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

#### 1.4 Build the demo images

Supply your public application key;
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

#### 1.5 Package the demo images

The packer accepts complete ESP-IDF BINs.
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
independently.

For an initial demo, you may set `SECURITY_VERSION=0`; zero is a valid initial
counter. For later releases, follow the
[manual release comparison](#9-threat-model-coverage-and-remaining-gaps) and
set `SECURITY_VERSION` to the approved product security counter before
packaging. It is not the application's semantic version or a timestamp.
The packer records your chosen value; it does not compare release history
or enforce replay prevention.

```sh
APP_BIN="$REPO/build/esp32s3/blink/blink.bin"
: "${SECURITY_VERSION:?Set the approved product security counter; 0 is valid}"
tools/host/run_python.sh pack \
  --input "$APP_BIN" --base 0x42000000 --output "$WORK/app.suf2" \
  --key "$KEYDIR/app-private.pem" --key-id "$KEY_ID" \
  --product "$PRODUCT" --family "$FAMILY" --creator suf2-firmware \
  --security-version "$SECURITY_VERSION"
sha256sum "$APP_BIN" "$WORK/app.suf2"
```

For another app, build its ESP-IDF project and set `APP_BIN` to its final
BIN. Do not feed ELF into SUF2's image converter, package a merged flash
image, or use a physical partition offset. ESP-IDF's own ELF-to-native-BIN
build step is expected. Choose a new output path for each release: the packer
refuses to overwrite packages. It has no `verify` command; acceptance is
checked by the receiver.

That is as far as today's tooling goes. The next goal is design work, not commands.

### Goal 2: Finish the integration work

Stop here before secure provisioning. The goal 1 commands build the demo, not the protected chain.
`SUF2_PRODUCTION=ON` rejects example provisioning inputs, and enabling hardware Secure Boot still trips the
configuration guard. Keep that guard until the work below is finished and reviewed.

| Work item | Why you need it | Described in |
| --- | --- | --- |
| P-256-authenticated native loading | IDF expects RSA-signed apps, so normal boot, recovery, fallback and wake and reset paths all need the P-256 check. | [Where stock ESP-IDF needs adaptation](#where-stock-esp-idf-needs-adaptation) |
| Embedded recovery manifest | The RSA-signed loader must carry the exact signed manifest and check recovery against it. No build target extracts or embeds it today. | [Authenticate recovery before it runs](#authenticate-recovery-before-it-runs) |
| Install and handoff rules | Signed container and page coverage, durable state and plaintext flash access. | [Installing an update](#installing-an-update) |
| Reset-time recovery input (optional) | Only if you want recovery for a hung app: a bounded sampling and fault-reporting policy. | [Recovery behavior](#5-recovery-behavior) |

Build the final recovery BIN, sign its manifest, then rebuild the loader with that manifest and the public key
before RSA-signing it. If a single recovery byte changes, you need a new manifest and a new loader release.

You are done when the [section 8 checks](#8-intended-acceptance-checks) pass on a spare board and the results are
recorded.

### Goal 3: Provision a device (irreversible)

> [!CAUTION]
> **Steps 3.4 to 3.6 permanently change the chip.** eFuses cannot be erased, and a wrong digest or policy value can
> leave a board that never boots again. Do not run any of this on today's demo, on a board you cannot lose, or
> before goal 2 is finished and qualified on a spare board.

These are operation references, not a tested sequence. The step numbers are for reading; your approved device
procedure sets the real order, including flash and fuse order, reset points, readback and final settings. Use one
step only where that procedure calls for it. The references apply to a fresh, authorized device only after
integration and hardware qualification.

They use unencrypted flash. [Flash-encrypted service](#changing-the-application-key-or-recovery-image)
is outside this profile; it needs a separate design and vendor procedure for
compatible encrypted repair artifacts and protection of the required secrets.

```mermaid
flowchart LR
    accTitle: Goal 3 steps and the points of no return
    accDescr {
        Signing the loader and reviewing the procedure change nothing on the
        board. Writing flash overwrites regions but can be repaired over ROM
        UART. Burning the key digest, enabling Secure Boot and applying the
        access policy are irreversible.
    }
    S31["3.1 Sign loader"] --> S32["3.2 Review procedure"] --> S33["3.3 Write flash"]
    S33 --> S34["3.4 Burn key digest"] --> S35["3.5 Enable Secure Boot"] --> S36["3.6 Access policy"]
    classDef safe fill:#e6f4ea,stroke:#1e8e3e
    classDef risky fill:#fef7e0,stroke:#f9ab00
    classDef stop fill:#fce8e6,stroke:#d93025,stroke-width:3px
    class S31,S32 safe
    class S33 risky
    class S34,S35,S36 stop
```

Green steps change nothing on the board, yellow overwrites flash, and red steps are the points of no return.

#### 3.1 Sign the loader (host only)

The build directory used above produces the second-stage bootloader at
`build/esp32s3/suf2-boot/bootloader/bootloader.bin`. For the protected chain,
rebuild the integrated loader with its final public key and recovery manifest
before signing this **unsigned native BIN**. Keep ESP-IDF build-time signing
disabled (`CONFIG_SECURE_BOOT_BUILD_SIGNED_BINARIES=n`) for offline signing.
Sign only the bootloader BIN, never the merged `esp32s3.bin` provisioning image:

```sh
BOOT_INPUT="$REPO/build/esp32s3/suf2-boot/bootloader/bootloader.bin"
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

Today's demo produces a bootloader at the same path. You can use it to test
these offline RSA commands, but signing it does not implement the protected
boot chain or its recovery-manifest checks.

Espressif's signing tool adds the native boot signature and padding. Include
that final size in the loader partition check. Offline RSA verification
does not prove that ROM, SUF2 or recovery will enforce the intended policy.

#### 3.2 Review the procedure and qualify it (no writes)

Follow the [shared safety gate](../../security/platform-security-considerations.md#provisioning-safety-gate) and vendor
sequencing. The procedure must cover artifact placement, RSA digest allocation,
Secure Boot enablement, unused digest slots, protection and the final
download and debug settings. Include expected readback, stop conditions and
failure and service handling. Treat a security-enabled first boot as an irreversible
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

#### 3.3 Write loader, table and recovery to flash (overwrites)

At the procedure's approved flash-write point, supply the reviewed partition
table, the exact recovery BIN bound to the loader's manifest, and their approved
physical offsets. No offset defaults are supplied because the final signed
layout may change. The paths below use the build directory from the walkthrough;
confirm they contain the final reviewed rebuild, not leftover demo artifacts.
Keep the target in ROM download mode and suppress automatic resets:

> [!WARNING]
> **This overwrites the loader and recovery regions.** Confirm the target, offsets and matching signed repair
> release first. A wrong write can leave SUF2BOOT unavailable until ROM UART repair.

```sh
PARTITION_BIN="$REPO/build/esp32s3/suf2-boot/partition_table/partition-table.bin"
RECOVERY_BIN="$REPO/build/esp32s3/suf2-boot/suf2_boot.bin"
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

#### 3.4 Burn the boot-key digest (irreversible)

Before you run this, every box must be true:

- [ ] Goal 2 is finished, and the exact artifact set passed qualification on a spare board with a record.
- [ ] The signed loader from step 3.1 verifies offline and matches the recovery manifest it embeds.
- [ ] The key block and digest purpose are unused and match the reviewed allocation.
- [ ] `boot-private.pem` is backed up offline, and you have tested the ROM UART service path.
- [ ] You have confirmed the serial port belongs to the authorized target.

At the approved digest-programming point, select an unused key block and digest
purpose from the reviewed allocation. This command takes the RSA **public PEM**,
computes the vendor digest and burns it; do not pass the digest BIN as its key
argument:

> [!CAUTION]
> **IRREVERSIBLE: stop and re-read the checklist.** This programs and write-protects the digest block and
> purpose. Erasing flash cannot undo it, and a wrong block or key leaves ROM rejecting every loader you sign.

```sh
: "${BOOT_KEY_BLOCK:?Set the approved unused BLOCK_KEYn}"
: "${BOOT_DIGEST_PURPOSE:?Set the approved SECURE_BOOT_DIGESTn}"
python -m espefuse --chip esp32s3 --port "$PORT" --before no_reset \
  burn_key_digest "$BOOT_KEY_BLOCK" "$KEYDIR/boot-public.pem" \
  "$BOOT_DIGEST_PURPOSE"
python -m espefuse --chip esp32s3 --port "$PORT" --before no_reset \
  summary "$BOOT_KEY_BLOCK" WR_DIS RD_DIS
```

The public digest must remain readable. Compare the result with
`boot-public-digest.bin` and check the complete protection and purpose state.
The P-256 application public key is embedded in SUF2, not burned into a
native RSA digest slot.

#### 3.5 Enable Secure Boot (irreversible)

If the approved procedure uses manual Secure Boot enablement, its command is:

> [!CAUTION]
> **IRREVERSIBLE: THE POINT OF NO RETURN.** ROM enforcement cannot be disabled afterward. Before writing, resolve
> key readability and protection, unused digest slots and secret-key sequencing, and confirm a bootable signed
> artifact set.

```sh
python -m espefuse --chip esp32s3 --port "$PORT" --before no_reset \
  burn_efuse SECURE_BOOT_EN 1
```

#### 3.6 Apply the access policy (irreversible)

Secure Boot enablement is not the whole provisioning policy. Final debug,
ROM-download, direct-boot and USB restrictions depend on the product. For this guide's service
path, retain Secure UART Download mode; disabling UART download would prevent
loader/key maintenance. Apply each reviewed field and value explicitly, retaining
the tool's confirmation prompts:

> [!CAUTION]
> **IRREVERSIBLE: one field at a time.** An incorrect field or value may permanently disable boot or service
> access. Confirm the target, approved setting and expected readback before each write.

```sh
: "${APPROVED_EFUSE_FIELD:?Set one field from the approved device procedure}"
: "${APPROVED_EFUSE_VALUE:?Set its approved value}"
python -m espefuse --chip esp32s3 --port "$PORT" --before no_reset \
  burn_efuse "$APPROVED_EFUSE_FIELD" "$APPROVED_EFUSE_VALUE"
```

Leave out `--force`, `--force-write-always`, `--do-not-confirm` and any automated
burn loop; the tool's prompts are your last check. Secure UART Download mode restricts available commands, including
full eFuse inspection; schedule required readback before those restrictions take
effect. Reset only at the procedure's approved point and confirm signed SUF2,
authenticated recovery and signed-app boot under the final restrictions.

##### If the device does not boot afterward

- **ROM rejects the loader:** if ROM UART download is still available, write a correctly signed loader from step
  3.1 again.
- **The wrong digest was burned:** ROM now rejects every loader signed with your key, and eFuses cannot be erased.
  Whether another unused digest slot can recover the board depends on the vendor procedure, so stop and review it
  before burning anything else.
- **Download mode was disabled:** there is no service path left. Treat the board as lost.

The last case, and a wrong digest with no spare slot, are terminal. Before asking anyone for help, record the
`get_security_info` output, the eFuse summary from step 1.2, the exact commands you ran and the SHA-256 of the signed
loader.

### Goal 4: Update applications after provisioning

#### 4.1 Package the new release

Package the new app as in [step 1.5](#15-package-the-demo-images), with a new output path and the approved
`SECURITY_VERSION`.

#### 4.2 Copy it to SUF2BOOT

Use authenticated SUF2BOOT for application updates. Loader, recovery and P-256
trust changes use the separate
[ROM UART service operation](#changing-the-application-key-or-recovery-image);
the fresh-device commands above are not a maintenance recipe.

With the intended board's authenticated SUF2BOOT drive mounted, preview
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

Add these ESP32-S3 outcomes to the [shared checks](../../security/platform-security-considerations.md#11-production-acceptance-and-evidence).
These are intended criteria, not recorded results or a procedure. For a first provisioning, boot and recovery
authorization matter most; the dedicated-button group applies only if you fit one. When extending
the [hardware test plan](../../tests/esp32s3-hardware-test-plan.md), give each
outcome its own case and record the observed result under the final settings.

**Boot authorization**

This group makes sure a bad loader never runs and only authorized apps boot.

- Modified loader: ROM rejects it before SUF2 runs.
- Wrong-RSA-key loader: ROM rejects it.
- P-256-only loader authorization: ROM rejects it.
- Valid committed P-256 application without a native RSA signature: it boots.
- Native RSA application signature without SUF2 authorization: SUF2 rejects it.

**Recovery authorization**

Recovery is the way back from a bad app, so it is checked as strictly as the app itself.

- Each recovery start: verification against the embedded manifest precedes
  execution.
- Modified recovery: it is refused.
- A normal app validly signed by `K_app`: it is rejected as a recovery image.

**Native image boundaries**

These stop a signed but malformed image from reaching memory it shouldn't.

- Segment destination outside permitted memory: reject the image.
- Entry point outside permitted application memory: reject the image.
- MMU mapping outside permitted memory or authenticated BIN coverage: reject it.
- Executable-page overreach beyond authenticated bytes: reject the image.

**Interrupted single-slot installation**

Power can fail at any moment. These confirm the loader and recovery survive and a half-written app never boots.

- Interrupted META/application writes: loader and recovery remain intact.
- Ambiguous saved state: the application remains ineligible to boot.
- Lost PSRAM candidate: require a fresh transfer unless authenticated resumption
  is possible.
- Failed durable invalidation: original application bytes remain unchanged.

**Recovery controls**

These cover the ways a user or a hung app reaches recovery.

- Running-app BOOT hold and release: request authenticated recovery through the RTC
  path.
- Consumed RTC request: the next reset does not repeat that request.
- GPIO0 held through the board's ROM-entry reset procedure: select ROM download,
  not SUF2 recovery.
- Each recovery request path with invalid recovery: recovery does not execute.

If a dedicated input is fitted:

- Hung application: independent reset with the button held selects recovery.
- Stable released input: preserve normal app/RTC selection.
- Unstable input at the sampling deadline: select authenticated recovery.
- Unstable input at the sampling deadline: boot diagnostics report the input fault.
- Stuck-asserted input: select recovery on every reset until released or repaired.

**USB updates and ROM service**

These cover the normal update path and the repair path of last resort.

- Valid recovery under final restrictions: native USB SUF2BOOT is usable.
- Retained Secure UART Download mode: `--no-stub` ROM repair works.
- Arbitrary downloaded code: it cannot execute through that ROM service path.
- Interrupted loader and recovery replacement: restore the matching signed repair
  release through ROM UART service.
- After `K_app` replacement: removed-key applications are rejected.
- After `K_app` replacement: a new-key application installs through SUF2BOOT.

Record the exact configuration when integration is ready. Unprovisioned demo
tests do not qualify these protected-device outcomes.

## 9. Threat-model coverage and remaining gaps

Use the existing [threat catalogue](../../reference/threat-model.md) and
[SUF2 threat responses](../../security/security-design.md#how-each-threat-is-treated)
rather than treating this guide as another catalogue. This profile adds a ROM
RSA root, authenticated recovery and ESP-native loading restrictions; those
are design intent, not verified compliance.

Freshness (O4) has release-side support. Compare the
[signed security version](../../spec/suf2-specification.md#63-signed-security-version)
with approved product release records before packaging, then supply the approved
value with `--security-version`. That can reduce accidental release downgrades,
but older signed packages remain replayable. For example, someone holding last year's signed package can still
install it, because the device keeps no minimum version. If devices must reject older
releases, separately design protected minimum and advancement state and enforce it
during installation, boot and recovery.

P-256 replacement (O5) is only partial key-lifecycle support. It changes trust
on a serviced device, not across a fleet. An older RSA-signed loader can restore
old P-256 trust unless loader rollback is prevented. Native RSA revocation follows
the separate eFuse policy.

Stored-firmware confidentiality (O7) is outside the plaintext reference profile.
Optional transit encryption (O6) depends on protected software keys and delivery
policy. The boot chain and UART repair promise none of runtime containment (O11), availability, or resistance to
invasive and fault-injection attacks.

So what should you do about the gaps? Decide which attackers you care about, then list the entry paths and writers
that still reach flash or RAM, and either close them or state them as out of scope.

Before a [verified-boot claim](../../reference/trust-chain.md#2-requirements-for-a-verified-boot-claim),
qualify every ESP32-S3 entry path and writer of flash, RAM, mappings and policy
against the chosen attacker scope. Resolve signing-key loss and service lockout,
and complete the [integration](#goal-2-finish-the-integration-work) and
[acceptance checks](#8-intended-acceptance-checks). The
[support and validation page](../../project/support-and-validation.md) owns
evidence, and so far there is none for this proposed protected chain.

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

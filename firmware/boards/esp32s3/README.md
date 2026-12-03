# SUF2 on ESP32-S3

Build a boot/recovery image, provision it through the ROM serial downloader,
then drag a signed blink application onto **SUF2BOOT**.

**Experimental; one limited single-board update/recovery run is recorded, but
this is not general hardware validation and no encrypted conformance is
claimed.** This is a development demo, not a production-ready secure-boot
solution. It does not enable hardware secure boot or flash encryption, disable
ROM download/debug access, or burn eFuses. Package authentication does not
protect a replaceable loader or its trusted keys. See the
[security limits](../../README.md#before-using-this-in-a-product).

## 1. Build the two images

You need:

- An ESP32-S3 board with at least **4 MiB flash and PSRAM**. Recovery buffers
  application data up to 1 MiB plus receiver tables in PSRAM.
- UART access for provisioning, logs and blink's update command.
- Native USB OTG access for SUF2BOOT: GPIO19 is D-, GPIO20 is D+. A USB-UART-only
  connector cannot expose the update drive.
- CMake 3.16+, Ninja, Python 3.10+ with `cryptography`, and the ESP-IDF tools.

Run these commands from the repository root:

```sh
git submodule update --init --recursive firmware/lib/esp-idf
git submodule update --init firmware/lib/tinyusb
firmware/lib/esp-idf/install.sh esp32s3
tools/firmware/build.sh esp32s3
```

The runner exports ESP-IDF for its process and builds both projects. It uses
the pinned SDK unless `IDF_PATH` selects another installation. The tracked
defaults select octal PSRAM for modules such as N16R8. For quad-PSRAM modules,
change the PSRAM mode in `config/sdkconfig.defaults` and clean-build both
projects so their generated configurations are refreshed.

The setting is stored in each ESP-IDF build cache; pass it again after `--clean`.
See [custom builds](#custom-builds-and-source-guide).

| Image | Output | Install through |
| --- | --- | --- |
| SUF2 bootloader and USB recovery | `build/esp32s3/esp32s3.bin` | ROM serial downloader at flash offset `0x0` |
| Signed blink application | `build/esp32s3/blink.suf2` | `SUF2BOOT` |

The recovery USB descriptors identify the manufacturer as `djdwinter` and the
product as `SUF2BOOT`. The USB IDs remain the shared `1209:0001` test ID; tools
such as `lsusb` may show their local database name, “Generic pid.codes Test PID,”
instead of the device's string descriptors.

The default build trusts and signs with intentionally public development test
keys. They demonstrate the workflow only; never use them for a product.
Intermediate BIN/ELF files, generated headers and `sdkconfig` stay under
`build/esp32s3/suf2-boot/` and `build/esp32s3/blink/`.

The released demo loader is built with `SUF2_PRODUCTION=ON` and empty
`SUF2_DECRYPTION_KEYS`, so it contains no AES master key and accepts only
signed, unencrypted packages. The encrypted-package test described in the
[hardware test plan](../../../docs/tests/esp32s3-hardware-test-plan.md) uses a
local development loader rebuilt with the matching test master key; it does
not apply to the released demo image.

## 2. Install the bootloader and recovery app

Connect the board's serial interface and identify its port. Replace
`/dev/ttyUSB0` below with your actual device:

```sh
# Inspect the command without writing hardware.
tools/firmware/flash.sh esp32s3 --port /dev/ttyUSB0 --dry-run

# Run only when you intend to provision the board.
tools/firmware/flash.sh esp32s3 --port /dev/ttyUSB0
```

The merged `esp32s3.bin` contains the custom second-stage bootloader, partition
table and recovery app. It is for initial provisioning, not a SUF2 package.
Its erased-value padding resets intervening gaps, including NVS/PHY data.
It ends before META and the installed application, preserving those regions.

With no valid committed application, the board starts USB recovery and exposes
**SUF2BOOT** through its native USB OTG connector. If a valid application was
already installed, it can start immediately instead; reflashing the loader is
not an update-mode request.

## 3. Install and run blink

1. Connect the native USB OTG interface and wait for **SUF2BOOT**.
2. Copy `build/esp32s3/blink.suf2` to that drive.
3. After successful authentication and installation, the board reboots into blink.
4. Type `u` on blink's **UART console**, not a USB CDC port, or hold BOOT for
   at least one second while blink is running. Release BOOT when the UART
   prompt appears; blink then restarts into SUF2 recovery.

Blink uses a WS2812-compatible RGB LED on **GPIO48** by default, blinking
reduced-brightness white/off. Change `CONFIG_SUF2_BLINK_GPIO` for the carrier
board's LED data pin, or select the single-color GPIO option in menuconfig for
an external LED.

On supported hosts, the flash helper can also copy the package to an already
mounted SUF2BOOT drive:

```sh
tools/firmware/flash.sh esp32s3 --app-only build/esp32s3/blink.suf2
```

**Never run `idf.py flash` in the blink project or flash its generated
bootloader.** The SDK's printed default flash command would replace the SUF2
bootstrap chain. Subsequent application updates need only the signed package
through SUF2BOOT, not another serial provisioning operation.

## Default flash segments

These are **demo implementation defaults**, not SUF2 wire-format requirements.
Offsets are relative to the start of physical flash; end offsets are exclusive.
The shared [partition table](config/partitions.csv) defines the application and
data partitions.

| Region | Flash start | Flash end | Reserved size | Contents |
| --- | --- | --- | --- | --- |
| Custom second-stage bootloader | `0x000000` | `0x020000` | 128 KiB | Boot selection, authenticated image verification and public keys |
| Partition table | `0x020000` | `0x021000` | 4 KiB | ESP-IDF partition definitions |
| NVS | `0x021000` | `0x027000` | 24 KiB | IDF nonvolatile data |
| PHY data | `0x027000` | `0x028000` | 4 KiB | IDF PHY data |
| SUF2 USB recovery app | `0x030000` | `0x130000` | 1 MiB | USB drive, PSRAM receiver, verification and installer |
| META | `0x130000` | `0x131000` | 4 KiB | Retained signed manifest, installation journal and commit record |
| Blink/application slot | `0x140000` | `0x240000` | 1 MiB | Complete authenticated ESP-IDF application BIN |
| Unassigned flash in the default 4 MiB configuration | `0x240000` | `0x400000` | 1792 KiB | Not used by this demo |

Gaps before the two app partitions provide alignment. The partitions are
64 KiB aligned for IDF's native mapping. There is one authorized application
slot, not A/B OTA slots; no OTA-selection metadata is used. Recovery writes only
META and the application slot, never the bootloader, partition table or itself.
Changing the layout requires coordinated changes to the partition table,
board configuration and boot policy; this is not a configurable generic layout.

### Application signing address is not a flash offset

Unlike RP2's flat XIP image, an ESP-IDF application BIN is a segmented native
container. This demo signs the **complete application BIN** as one region at
**`0x42000000`**, the IROM execution-mapping window base, not its physical
partition offset `0x140000`. Its signed segment headers define the actual
mapping, RAM loads and entry point.

The build already packages blink this way. For another application, sign its
complete native BIN, not a merged flash image, ELF, or flat ELF/HEX conversion.
For example, with the development settings:

```sh
tools/host/run_python.sh pack \
  --input build/esp32s3/blink/blink.bin --base 0x42000000 \
  --output my-blink.suf2 --key secret/signing-private.pem --key-id 1 \
  --product SUF2ESP32S3 --family 0xc47e5767 --creator suf2-firmware
```

Both stages accept exactly one region at that window base. This experimental
native-container profile is not a flat-image conformance claim; it needs
specification/conformance review before promotion to a production profile.

## Recovery and troubleshooting

Recovery authenticates and checks the complete PSRAM candidate before changing
application flash. It then programs the image, verifies installed bytes,
journals and commits. The second stage authenticates the retained manifest and
rehashes the image on every boot before authorizing it for IDF boot selection.

- **SUF2BOOT does not appear:** use the native USB OTG connector, not just
  USB-UART. Check UART logs for PSRAM/configuration errors. If blink is running,
  type `u` on UART to request recovery.
- **BOOT does not open SUF2BOOT:** holding GPIO0/BOOT through reset selects the
  ROM downloader, not SUF2 recovery. While blink is running, hold BOOT for at
  least one second and release it at the UART prompt; the app waits for release
  before using the one-shot RTC recovery request. The `u` UART command is an
  alternative. Follow the
  [ESP32-S3 hardware test plan](../../../docs/tests/esp32s3-hardware-test-plan.md)
  to record the USB update/recovery observations.
- **A package is rejected:** read `STATUS.TXT` and UART logs. `INFO_SUF2.TXT`
  shows the configured product and limits. Eject the drive before retrying a
  complete copy with matching product, family and signing key.
- **Power failed during an update:** a rejected candidate leaves application
  flash untouched, but failure after installation starts can invalidate the old
  image. Recovery reverifies and finishes a pending journal; an incomplete
  journal requires a fresh package copy. There is no previous-image rollback.
- **A build still refers to the old top-level configuration files:** run
  `tools/firmware/build.sh esp32s3 --clean` once after this layout change.
  It deletes only the ESP32-S3 build directory and regenerates both project
  configurations. Reapply any local `sdkconfig` customizations afterward.

## Custom builds and source guide

The top level follows RP2's shared-board organization:

| Path | Purpose |
| --- | --- |
| [suf2_esp32s3.cmake](suf2_esp32s3.cmake) | Shared keys, product policy, configuration generation and validation |
| [suf2_board_config.h.in](suf2_board_config.h.in) | Shared generated flash-layout and provisioning definitions, named like RP2's template |
| [esp_idf_import.cmake](esp_idf_import.cmake) | SDK selection and ESP32-S3 target import |
| [config/](config/) | Shared ESP-IDF defaults and partition table |
| [suf2-boot/](suf2-boot/README.md) | Second-stage bootloader, recovery entry point, USB, update, storage and ports |
| [blink/](blink/README.md) | Signed example application and UART update request |

Unlike RP2's single Pico SDK project, ESP-IDF needs two independently linked
projects. Their CMake entry points remain inside `suf2-boot/` and `blink/`;
the build script builds both with separate caches and shared settings.
Do not combine their SDK build directories.

`--key`, `--no-sign`, `--clean` and extra CMake arguments work as on RP2.
For example, use matching private/public keys:

```sh
tools/firmware/build.sh esp32s3 --key /absolute/path/private.pem -- \
  -DSUF2_TRUSTED_KEYS=1:/absolute/path/public.pem
```

Development packaging uses the first configured signing-key ID. An empty
`SUF2_SIGNING_KEY` skips packaging, not authentication. `SUF2_PRODUCT_NAME`
defaults to `SUF2ESP32S3`; `SUF2_FAMILY_ID` defaults to `0xc47e5767`.
Production builds require a non-default product name, provisioned public keys
outside the example-key folders and `--no-sign`; sign releases offline.
`SUF2_PRODUCTION=ON` is a build guard, not hardware security provisioning.

Shared [sdkconfig defaults](config/sdkconfig.defaults) enable octal PSRAM and
an 8 KiB recovery main-task stack. Use ESP-IDF configuration for board-specific
blink GPIO selection. Existing `sdkconfig` files retain their settings rather
than automatically taking changed defaults.
Keep both projects' eight-byte custom RTC reservation, CRC exclusion and CPU0
main-task affinity consistent so the one-shot recovery request works.

`SUF2_DECRYPTION_KEYS` selects recovery's master-key bundles, defaulting to the
published test master key in development. An explicit empty value disables
provisioning. The second stage contains only public signing keys and verifies
installed plaintext without AES access. Do not publish recovery binaries
containing AES secrets. See [key provisioning](../../README.md#keys-product-name-and-family).

Automated checks cover cross-builds, image/partition bounds, merged-loader
components, key consistency and authentication of the complete blink BIN. A
single local run confirmed signed-only and fully encrypted package installation,
LED activity, mass-storage disappearance and BOOT recovery on one ESP32-S3
N16R8 board; see the
[hardware test record](../../../docs/tests/records/2026-12-03-esp32s3-usb-update-hardware.md).
Other hardware behavior, including power-loss recovery and the ROM
SHA/micro-ecc bootloader port, remains unverified. Follow the
[manual validation checklist](../../README.md#manual-bootloader-validation).
Installed firmware is plaintext, and no anti-rollback is configured: an older,
correctly signed application remains acceptable.

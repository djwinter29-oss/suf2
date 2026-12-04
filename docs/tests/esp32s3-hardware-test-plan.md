# ESP32-S3 USB update and recovery hardware test plan

## Purpose and limits

Exercise the ESP32-S3 demo's signed-only and encrypted SUF2 update paths on
the target board. For each package, confirm that installation starts the
blinking application, removes the recovery mass-storage drive, and that BOOT
returns the board to recovery with the drive available again.

This is a manual demo test, not a conformance result, security review,
production qualification, or general hardware validation. The repository's
published signing and master-key files are public test fixtures; successful
use demonstrates workflow compatibility only, not publisher trust or
confidentiality. The [ESP32-S3 guide](../../firmware/boards/esp32s3/README.md)
owns board layout, installation details, and platform limitations.

## Released demo versus local encrypted test

The released demo loader is built with `SUF2_PRODUCTION=ON` and an empty
`SUF2_DECRYPTION_KEYS`; it contains no AES master key. Released demo packages
are signed-only, so encrypted packages are not supported by the released
loader. The encrypted case in this plan applies only to a matching local
development loader built with the test master key below. Do not treat the
local encrypted-package result as a test of the released demo artifact.

## Board and connections

Record the board as **ESP32-S3 N16R8 development board**. Before the run,
record its manufacturer and exact model from the board markings; N16R8 alone
does not identify the carrier-board design.

Keep both USB connections attached for the entire test:

1. **UART console:** the board's USB-UART connection, for 115200-baud logs.
   Record the host serial path and USB ID. The current setup enumerates a
   QinHeng USB serial adapter (`1a86:55d3`).
2. **Native USB OTG:** the ESP32-S3 USB connection on GPIO19/20, for recovery
   mass storage. In application mode the drive is expected to be absent; the
   port may enumerate as ESP32 USB JTAG/serial (`303a:1001`). In recovery,
   expect the `SUF2BOOT` drive and the demo's `1209:0001` USB ID.

Do not treat the USB-UART adapter or the ESP32 JTAG/serial interface as the
mass-storage drive. Record `lsusb` and `lsblk` observations for each state.

## Test artifacts

Use the development build's matching product, family, signing key and
decryption key:

| Case | Package | Expected transport |
| --- | --- | --- |
| Signed-only | `build/esp32s3/blink.suf2` | Signed; no package encryption |
| Encrypted | `build/esp32s3/blink-encrypted.suf2` | Signed; `--encrypt all`, including manifest content |

Build the ESP32-S3 loader and signed-only package:

```sh
tools/firmware/build.sh esp32s3
```

The default development recovery build provisions the public test master key
as ID `1`. Create the encrypted package from the same complete native
ESP-IDF application BIN used by the signed-only package:

Take `family` and `base` for `esp32s3` from the
[developer build guide](../implementers/building-demos.md#3-select-the-target-and-generate-signing-keys).

```sh
family=...   # from the target table
base=...     # from the target table
tools/host/run_python.sh pack \
  --input build/esp32s3/blink/blink.bin \
  --output build/esp32s3/blink-encrypted.suf2 \
  --key secret/signing-private.pem --key-id 1 \
  --product SUF2ESP32S3 --family "$family" --base "$base" \
  --encrypt all --master-key secret/master-key.pem --master-key-id 1
```

The ESP32-S3 demo signs the complete application BIN at its execution-window
base, not at its physical flash partition offset. Do not package the merged
loader image or flash the blink project's generated bootloader. The AES
master key is test-only and public; never use this procedure or key for a
product.

## Procedure

### One-time setup

1. Connect both USB cables described above and identify the UART port.
2. Build the matching ESP32-S3 demo artifacts.
3. If this board does not already have the matching SUF2 boot/recovery image,
   provision it once using the documented serial method:

   ```sh
   tools/firmware/flash.sh esp32s3 --port /dev/ttyUSB0
   ```

   Replace the example port with the recorded UART port. This writes the
   merged bootloader, partition table, and recovery image. Do not repeat this
   between package cases; normal application updates use `SUF2BOOT`.
4. Confirm that `SUF2BOOT` is mounted and record the initial `lsusb` and
   `lsblk` output.

### Run each package case

Run these steps first with `build/esp32s3/blink.suf2`, then repeat with
`build/esp32s3/blink-encrypted.suf2`:

1. Record the package filename and SHA-256. Copy that exact package to the
   root of the mounted `SUF2BOOT` drive, then wait for installation and reboot.
2. Confirm from UART logs that the application starts and from the physical
   LED that it blinks. Confirm that the `SUF2BOOT` mass-storage drive is no
   longer mounted. Record `lsusb`, `lsblk`, and relevant UART output.
3. While blink is running, hold BOOT for at least one second. When the UART
   reports that BOOT must be released, release it. The app should then request
   SUF2 recovery and restart. Do not hold BOOT through reset; GPIO0 held low
   at reset selects the ROM downloader instead.
4. Confirm that the recovery app starts, `SUF2BOOT` is mounted again, and the
   USB ID is `1209:0001`. Record UART output and `lsusb`/`lsblk`.
5. Mark this case **Pass** only if all three observations succeed: blinking
   application, recovery drive absent while blink runs, and recovery drive
   restored after BOOT.

Check `STATUS.TXT` and UART diagnostics if installation fails or the drive
returns unexpectedly. Record an explicit **Fail** and the observed error;
do not infer success from a build, package verification, or reset alone.

## Record template and completion rule

Create a dated record in [records/](records/) using
`YYYY-MM-DD-esp32s3-usb-update-hardware.md`. Record the board manufacturer and
model, both USB connections and IDs, host/SDK versions, tested revision,
loader/package SHA-256 values, and relevant UART/USB observations. Do not
include private or master key contents.

| Case | App starts and LED blinks | Drive absent in app | BOOT returns to `SUF2BOOT` | Result |
| --- | --- | --- | --- | --- |
| Signed-only | Not run | Not run | Not run | Not run |
| Encrypted (`all`) | Not run | Not run | Not run | Not run |

The overall result is **Confirmed** only after both rows pass on the same
identified board with both USB connections attached. Distinguish **Not run**
from **Fail** and **Pass**. Host-side package verification is useful
preflight evidence but cannot confirm the physical workflow.

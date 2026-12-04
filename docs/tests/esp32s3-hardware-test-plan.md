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

## Failure and interruption cases

These cases are additional to the signed-only and encrypted happy paths above
and are not included in their **Confirmed** result. The application slot is
rewritten in place, so an interrupted copy may lose the previous application.
The expected recovery path is the separate second-stage bootloader and USB
recovery app, not atomic rollback. Run only on an explicitly authorized
development board with a known serial recovery image and a complete,
reinstallable test package. Never use a product or sole-copy device, and do
not interrupt bootloader provisioning or security provisioning.

| Case | Procedure | Required observation |
| --- | --- | --- |
| Invalid signature | Copy a valid test package, change one signed application byte without resigning, then copy the altered package to `SUF2BOOT`. | Recovery rejects it; it does not select the altered image. Record `STATUS.TXT` and UART output. Verify the app slot and metadata remain unchanged by readback where available; then reinstall the untouched package. |
| Invalid encrypted tag | In a valid `firmware`-encrypted package, change the GCM tag on the first encrypted image block without changing its ciphertext. | Recovery rejects it before copying the candidate; preserve the installed app and committed metadata. Record `STATUS.TXT`, UART output and readback where available. |
| B39: partial flash writes | The one-region ESP32-S3 profile stages a complete image and programs whole sectors; it does not expose partial-region writes into one sector. | Mark B39 **N/A** for this demo profile with that reason. Exercise the final-sector preservation case under B40 instead. |
| B40: excluded sector tail | Install a valid signed image ending partway through an erase sector that contains known bytes beyond the image. | Preserve every excluded byte in the sector, or reject before destructive writes. Record the before/after sector contents. |
| B41: slot bound | Copy a correctly signed single-region package larger than the authorized application slot. The ESP32-S3 profile permits one region; the later-region variation is not applicable. | Reject before changing the app slot or committed metadata. Record readback evidence where available. |
| Interrupted app copy | While `STATUS.TXT` reports installation, interrupt board power during the in-place app-slot copy, then restore power. | The bootloader remains available, refuses to boot an incomplete image, and enters USB recovery. Re-copying the complete valid package restores a bootable app; the previous app need not survive. |
| Pending commit replay | Interrupt after the app copy and verification but before the commit record is complete. | Recovery reauthenticates the installed bytes and completes the pending commit, or remains in recovery with a clear error. Confirm the committed image is revalidated by the second stage on normal boot. Mark **Not run** if the interruption point cannot be identified. |

Use controlled power interruption only with a documented recovery path.
Record the exact interruption point; if it cannot be distinguished from an
ordinary reset, do not claim that a particular journal state was tested.

## ROM crypto and resource evidence

The encrypted recovery path exercises its Mbed TLS provider; normal second-stage
boot exercises the ROM SHA and micro-ecc signature-verification path. A
successful happy-path install alone does not qualify either provider. To claim
ESP32-S3 integration qualification, record the valid signed/encrypted and
negative-signature/tag outcomes above, plus the tested firmware revision and
provider/toolchain details. Also attach the
[resource report](../../firmware/suf2/README.md#resource-evidence-and-remaining-platform-gates)
and measured target stack/heap peaks at maximum supported reception load, with
the chosen limits and margin. Static estimates or host measurements do not
replace target measurements; mark unavailable evidence **Not run**.

## Record template and completion rule

Create a dated record in [records/](records/) using
`YYYY-MM-DD-esp32s3-usb-update-hardware.md`. Record the board manufacturer and
model, both USB connections and IDs, host/SDK versions, tested revision,
working-tree state, exact commands, loader/package SHA-256 values, resource
report and measurements, and relevant UART/USB observations. Do not include
private or master key contents.

| Case | App starts and LED blinks | Drive absent in app | BOOT returns to `SUF2BOOT` | Result |
| --- | --- | --- | --- | --- |
| Signed-only | Not run | Not run | Not run | Not run |
| Encrypted (`all`) | Not run | Not run | Not run | Not run |

Record the failure and interruption cases above in a separate table in the
same execution record. Keep their results **Not run** until each case is
actually exercised; the two happy-path rows do not imply those cases passed.

The overall result is **Confirmed** only after both rows pass on the same
identified board with both USB connections attached. Distinguish **Not run**
from **Fail** and **Pass**. Host-side package verification is useful
preflight evidence but cannot confirm the physical workflow.

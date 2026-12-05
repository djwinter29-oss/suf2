# Rust ESP32-S3 boot-selection hardware test report — 2026-12-05

This records the experimental Rust second-stage bootloader
(`firmware-rs/boards/esp32s3/`) on an ESP32-S3, following the
[ESP32-S3 hardware test plan](../esp32s3-hardware-test-plan.md). The Rust build
replaces only the boot decision. The USB recovery app remained the C
`suf2_boot` app already on the board (built 2026-12-03, see the
[C report](2026-12-03-esp32s3-usb-update-hardware.md)), so this report does not
test a Rust recovery app.

## Test setup

- Board: ESP32-S3 (QFN56, revision v0.2), 16 MB flash, 8 MB PSRAM, MAC
  `50:78:7d:17:3e:8c`. Board model was not recorded.
- Connections: UART bridge `1a86:55d3` (`/dev/ttyACM1`) for flashing and
  console; the native USB port (`1209:0001`, `/dev/sdb`) for SUF2BOOT. The
  Espressif USB-JTAG unit `303a:1001` was also present.
- Tested revision: commit `bd40a09`. The only working-tree change related to
  this test is this report; build artifacts are ignored.
- Host: Linux, esptool 4.14.0 (from the ESP-IDF environment set up by
  `tools/firmware/lib/esp_idf_env.sh`).
- Safety: no eFuse, flash-encryption or secure-boot provisioning was done. The
  C ESP32-S3 blink project's generated bootloader was not flashed.

## Loader provisioning

The previous boot area was backed up first (`0x0`–`0x21000`, Git-ignored
`build/esp32s3-backup/boot-and-ptable-0x0-0x21000.bin`, SHA-256
`15dd5cd498f1cd6b20d0976246718591d141f8bb27cf6634294bab90a7e5d72f`). The
existing partition layout already matched the Rust build's (`recovery` at
`0x30000`, `suf2_meta` at `0x130000`, `candidate` at `0x140000`).

```sh
tools/firmware/rust-flash.sh esp32s3 --port /dev/ttyACM1
```

It wrote only the Rust bootloader `esp32s3.bin` at `0x0` (SHA-256
`f28ba7699689c35bc567e5da66c0de5569baf70f1d23955ec024417f7e9dbe71`) and
`partition-table.bin` at `0x20000` (SHA-256
`5eab4c0e8d359e56a434fac95aaf89ea82f5c3a80646e4832a407230f9be524e`).
esptool reported `Hash of data verified` for both. This replaced the C
bootloader; the recovery app and installed application were not rewritten.

First boot printed the Rust bootloader's compile time (2026-12-05) and
`suf2_boot: authenticated application selected`, then ran the C blink app that
was already installed from 2026-12-03.

## Entering recovery

While the app ran, the tester held BOOT for about one second and the LED went
off. The console showed `BOOT held; release to enter SUF2 recovery` and
`Requesting SUF2 recovery`, then a software reset into project `suf2_boot`.
`lsusb` showed `1209:0001` and `lsblk` showed `SUF2BOOT`. `STATUS.TXT` reported
`State: ready/receiving`, `Last error: OK`. `INFO_SUF2.TXT` reported product
`SUF2ESP32S3`, family `0xc47e5767`, execution window `0x42000000`, largest
image 1048576 bytes, decryption available.

## Signed-only package

`build/rust-esp32s3/blink.suf2`, SHA-256
`d3e6ae69ed0c25b586e6846c45db2729a19790da9a18bc459c4f712dad6b974f`, was
copied to the mounted drive (`sudo -A mount -o uid=…,gid=… /dev/sdb`) and
synced; the copy exited 0.

The board rebooted. The console showed `suf2_boot: authenticated application
selected`, project `blink`, and `White/off WS2812 blink on GPIO 48`. The tester
confirmed the LED blinking. After the tester held BOOT again for about one
second the LED went off, and SUF2BOOT returned as `1209:0001` on `/dev/sdb`
with `STATUS.TXT` reporting `State: ready/receiving`, `Last error: OK`.

## Fully encrypted package

With the same bootloader, not reflashed,
`build/rust-esp32s3/blink-encrypted.suf2` (SHA-256
`c89f51ad44c37453ce77c9a6c81b8c8d6aef1c0836e8e838b9da0be1fca8d6a6`, built with
`--encrypt all`) was copied the same way; the copy exited 0. The tester
confirmed the LED blinking. After a one-second BOOT hold the LED went off and
SUF2BOOT returned with `STATUS.TXT` reporting `State: ready/receiving`, `Last
error: OK`. The console capture after the first signed-only install was not
reviewed line by line for the encrypted run.

## Results

| Target | Package | Rust bootloader selects authenticated app | LED blinks | BOOT returns mountable SUF2BOOT | Result |
| --- | --- | --- | --- | --- | --- |
| ESP32-S3 / Rust boot + C recovery | Signed-only | Console shows selection after install | Confirmed by tester | Confirmed; mount and `STATUS.TXT` verified | Pass |
| ESP32-S3 / Rust boot + C recovery | Encrypted (`all`) | Tester observed blinking after install | Confirmed by tester | Confirmed; mount and `STATUS.TXT` verified | Pass |

## Scope

Target stack/heap measurement: **Not run**.

These are manual signed-only and fully encrypted update-path tests of one
board using the Rust bootloader with the existing C recovery app. The Rust
boot check needs no AES key because the recovery app stores the image
decrypted. The blink rate was not measured and `STATUS.TXT` does not show an
installed package ID. The tests do not establish failure, storage,
interruption or tamper cases, a Rust recovery app, other boards, security
assurance or product qualification.

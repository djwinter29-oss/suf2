# ESP32-S3 signed blink example

Build with `tools/firmware/build.sh esp32s3`; see the [board guide](../README.md).
By default the app blinks one WS2812-compatible RGB LED white/off every 500 ms
on GPIO48 at reduced brightness. Change `CONFIG_SUF2_BLINK_GPIO` for the
carrier board's LED data pin. In menuconfig, select the single-color GPIO
option to use a plain external LED instead; do not choose pins used for USB,
flash or board peripherals.

Type `u` on UART or hold BOOT for at least one second while blink is running.
Release BOOT when prompted; the app waits for release before setting the
one-shot RTC request and restarting into SUF2 recovery. Holding BOOT through
reset selects the ESP32-S3 ROM downloader before the SUF2 loader can run. The
shared [recovery-request helper](../suf2-boot/src/boot/update_request.h) uses
IDF's reserved eight-byte custom RTC FAST region on CPU0; keep the shared
reservation and CRC-exclusion settings.

Install **`blink.suf2` through SUF2BOOT**. The native `blink.bin` is the signing
input, not a loader-provisioning file. Never flash this project's generated
bootloader or run its default `idf.py flash` command: that replaces the SUF2
bootstrap chain.

Both the build script and direct ESP-IDF development builds create
`build/esp32s3/blink.suf2`, using the public development test key by default.
The ELF and native BIN stay under `build/esp32s3/blink/`. An empty
`SUF2_SIGNING_KEY` skips packaging; unsigned applications are never accepted.

# SUF2 on RP2040 and RP2350

Build an authenticated-update bootloader, install it through the chip's ROM
BOOTSEL drive, then drag a signed blink application onto **SUF2BOOT**.

This is a development demo of the SUF2 profile, not a production-ready
secure-boot solution. RP2040 has no hardware secure boot; this RP2350 demo
does not enable hardware secure boot or provision OTP. Protecting the loader
and its trusted keys is a separate platform responsibility. See the
[security limits](../../README.md#before-using-this-in-a-product).

## 1. Build the two images

Install the [firmware prerequisites](../../README.md#getting-the-libraries),
including the Arm embedded toolchain, CMake, Python and `cryptography`.
Run the following from the repository root, choosing your chip:

```sh
# Raspberry Pi Pico / RP2040
tools/firmware/build.sh rp2040

# Raspberry Pi Pico 2 / RP2350 (Arm)
tools/firmware/build.sh rp2350
```

| Chip | Default board | Default flash | ROM BOOTSEL drive |
| --- | --- | --- | --- |
| RP2040 | Pico (`pico`) | 2 MiB | `RPI-RP2` |
| RP2350 | Pico 2 (`pico2`) | 4 MiB | `RP2350` |

Each build produces two deployable files:

| Image | RP2040 output | RP2350 output | Copy to |
| --- | --- | --- | --- |
| SUF2 bootloader | `build/rp2040/rp2040.uf2` | `build/rp2350/rp2350.uf2` | ROM BOOTSEL drive |
| Signed blink application | `build/rp2040/blink.suf2` | `build/rp2350/blink.suf2` | `SUF2BOOT` |

The default build trusts and signs with intentionally public development test
keys. They demonstrate the workflow only; never use them for a product.
ELF, BIN and linker-map intermediates remain in the build directory's
`suf2-boot/` and `blink/` subfolders.

## 2. Install the bootloader

1. Hold **BOOTSEL** while connecting the board by USB.
2. Copy the loader UF2 for your chip to its ROM drive from the table above.
3. On a board without a valid installed SUF2 application, the loader starts
   and exposes a new drive named **SUF2BOOT**.

The loader UF2 installs only the loader region; it does not erase an existing
SUF2 application or its metadata. If a valid application is already installed,
it may start immediately instead. Use blink's update command below to return
to SUF2BOOT.

## 3. Install and run blink

1. Copy your chip's `blink.suf2` to **SUF2BOOT**, not the ROM drive.
2. After authentication and installation succeed, the board reboots into blink.
3. On the default Pico/Pico 2 boards, the onboard LED blinks in the
   application; it stays off while SUF2BOOT is idle. The loader still uses
   LED signals while receiving a package or reporting a failure. Type `u` on
   blink's USB serial port or hold BOOTSEL for one second while blink is
   running to request SUF2BOOT. Release BOOTSEL when prompted; holding it
   through reset enters the chip's ROM downloader instead.

SUF2BOOT is a virtual update drive, not general-purpose file storage. The
`.suf2` file is a signed package: the loader extracts the application bytes,
stores authenticated metadata separately, and verifies the installed image
before booting it. Do not copy the intermediate BIN or ELF instead.

## Default flash segments

These are **demo implementation defaults**, not SUF2 wire-format requirements.
Offsets below are relative to the start of external flash; end offsets are
exclusive.

| Region | Flash start | Flash end | Reserved size | Contents |
| --- | --- | --- | --- | --- |
| SUF2 bootloader, both chips | `0x000000` | `0x010000` | 64 KiB | SDK startup, loader code and bundled trusted keys |
| META, both chips | `0x010000` | `0x011000` | 4 KiB | Retained signed manifest, installation journal and commit record |
| Blink/application slot, RP2040 | `0x011000` | `0x200000` | 1980 KiB | Installed application; unused slot space is not a second image |
| Blink/application slot, RP2350 | `0x011000` | `0x400000` | 4028 KiB | Installed application; unused slot space is not a second image |

The CPU's execute-in-place (XIP) flash window begins at `0x10000000`, so the
application is linked at **`0x10011000`** on both chips. The application vector
table is at `0x10011100` on RP2040 and `0x10011000` on RP2350. Blink is already
linked and packaged for these addresses; do not rebase it manually.

The slot size is not the accepted-image limit: `SUF2_MAX_IMAGE_SIZE` defaults
to **1 MiB**, subject to the available slot size, and the receiver also limits
package block count. The loader, META and application boundaries are derived
from `SUF2_LOADER_SIZE` and `SUF2_FLASH_SIZE` in
[suf2_rp2.cmake](suf2_rp2.cmake). Changing them requires rebuilding both loader
and application with matching settings; the table above no longer applies.

Updates stream directly into this single application slot, leaving the loader
region untouched. There is no A/B slot or previous-image rollback. An
interrupted copy can leave no bootable application: reconnect, let the loader
enter SUF2BOOT and copy the signed package again.

## If something goes wrong

- **Only the ROM drive appears:** install the correct loader UF2 for your chip.
- **Blink runs but SUF2BOOT is absent:** type `u` on blink's USB serial port or
  hold BOOTSEL for one second while blink is running, then release it when
  prompted. Holding BOOTSEL through reset or connection enters the chip's ROM
  downloader, not SUF2 update mode.
- **A package is rejected:** read `STATUS.TXT` for the last error and
  `INFO_SUF2.TXT` for the loader's product, family, application base and limits.
  Use the package from the matching chip build and signing configuration.
- **A copy was interrupted:** wait for SUF2BOOT to reappear, or reconnect the
  board, then copy the complete package again.
- **An old build cache is rejected:** rerun the selected build with `--clean`,
  for example `tools/firmware/build.sh rp2040 --clean`. This deletes that
  chip's build directory.

## Custom builds and source guide

For direct CMake use:

```sh
cmake -S firmware/boards/rp2 -B build/rp2040 -G Ninja -DSUF2_BOARD=rp2040
cmake --build build/rp2040
```

For RP2350, use `SUF2_BOARD=rp2350` and a separate `build/rp2350` directory.
RP2350 RISC-V is not supported. For another board, set `PICO_BOARD` and, if
needed, `SUF2_FLASH_SIZE`; the board must match the selected chip. The build
script accepts CMake settings after `--`.

After configuration, build just the loader with `--target suf2_loader` or
just the example with `--target blink`. An empty `SUF2_SIGNING_KEY`, or the
build script's `--no-sign`, skips application packaging; it does not permit
unsigned installation.

- [Bootloader guide](suf2-boot/README.md): main flow, USB, update, storage and
  crypto/key adapter source layout.
- [Blink guide](blink/README.md): example application and update request.
- [Firmware guide](../../README.md#keys-product-name-and-family): key and
  product configuration; also covers
  [writing your own application](../../README.md#writing-your-own-application)
  and the [manual hardware validation checklist](../../README.md#manual-bootloader-validation).
- [Pico/Pico 2 hardware test plan](../../../docs/tests/rp2-hardware-test-plan.md):
  repeat signed-only and encrypted recovery checks on both boards.
- [Board configuration template](suf2_board_config.h.in): generated settings
  shared by the loader and application.

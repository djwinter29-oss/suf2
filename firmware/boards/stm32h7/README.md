# SUF2 on STM32H753 (NUCLEO-H753ZI)

Build an authenticated-update bootloader, program it over the on-board
ST-LINK, then drag a signed blink application onto **SUF2BOOT** through the
board's user USB port.

This is a development demo of the SUF2 profile, not a production-ready
secure-boot solution. It does not configure readout protection (RDP), write
protection, secure access mode or any other option byte, and the ST-LINK
debug port stays open. Protecting the loader and its trusted keys is a
separate platform responsibility. See the
[security limits](../../../README.md#before-using-this-in-a-product).

The register-level port uses CMSIS device headers only, not STM32Cube HAL.
It reuses the RP2 demo's platform-independent receiver, image verification,
USB mass-storage glue and example Mbed TLS crypto/key ports.

## 1. Build the two images

Install the [firmware prerequisites](../../README.md#getting-the-libraries):
the Arm embedded toolchain, CMake, Ninja, Python and `cryptography`.
From the repository root:

```sh
tools/firmware/build.sh stm32h753
```

The script fetches the pinned `mbedtls`, `tinyusb`, `CMSIS_5` and
`cmsis_device_h7` submodules if they are missing.

| Image | Output | Install through |
| --- | --- | --- |
| SUF2 bootloader | `build/stm32h753/stm32h753.elf` (and `.bin`) | ST-LINK (SWD) |
| Signed blink application | `build/stm32h753/blink.suf2` | `SUF2BOOT` |

The default build trusts and signs with intentionally public development test
keys. They demonstrate the workflow only; never use them for a product.
Intermediates and linker maps remain under `suf2-boot/` and `blink/`.

## 2. Install the bootloader

Connect the ST-LINK USB port (CN1) and the user USB port (CN13). With OpenOCD
installed:

```sh
tools/firmware/flash.sh stm32h753            # loader only
tools/firmware/flash.sh stm32h753 --dry-run  # print the command instead
```

This runs `openocd -f interface/stlink.cfg -f target/stm32h7x.cfg` and
programs, verifies and resets. It writes ordinary flash only; it never changes
option bytes. STM32CubeProgrammer or `st-flash` can program the `.bin` at
`0x08000000` instead.

Programming the loader erases only its 128 KiB sector. It does not erase META
or an installed application. Without a valid application the loader enters
update mode and the user USB port exposes **SUF2BOOT** (USB ID `1209:0001`,
serial number derived from the chip's unique ID).

## 3. Install and run blink

1. Copy `blink.suf2` to **SUF2BOOT**, or run
   `tools/firmware/flash.sh stm32h753 --blink` to program the loader and copy
   the package to a mounted drive.
2. After authentication and installation succeed, the board reboots into blink.
3. The yellow LED (LD2) toggles every 250 ms and the ST-LINK virtual COM port
   prints a banner at 115200 baud. Type `u` there, or press the blue user
   button (B1), to reboot into SUF2BOOT.

To enter update mode at any time, hold the blue user button B1 and press and
release the black reset button B2; keep B1 held for a moment after releasing
B2. The loader requires B1 to read pressed for 30 ms, so a brief glitch does
not trigger it, and `STATUS.TXT` then reports "user button held at reset".
Otherwise a valid installed application starts immediately. Configure with
`-DSUF2_UPDATE_BUTTON=OFF` to disable both button paths and rely on blink's
`u` command only; the button never bypasses package authentication.

| Loader LED | Meaning |
| --- | --- |
| Green (LD1), slow blink | Waiting for a package |
| Green, fast blink | Receiving a package |
| Red (LD3), one short flash per second | The last package was rejected; see `STATUS.TXT` |
| Red, steady | Unrecoverable configuration error |

## Default flash segments

These are **demo implementation defaults**, not SUF2 wire-format requirements.
The STM32H753 has 2 MiB of flash in two banks of eight 128 KiB sectors.

| Region | Address | Size | Contents |
| --- | --- | --- | --- |
| SUF2 bootloader | `0x08000000` | 128 KiB | Startup, loader code and bundled trusted key |
| META | `0x08020000` | 128 KiB | Retained signed manifest, installation journal and commit record |
| Blink/application slot | `0x08040000` | 1792 KiB | Installed application, across both banks |

Blink is linked and packaged at **`0x08040000`**, which is also its vector
table. Package regions must start on 128 KiB sector boundaries. The
accepted-image limit defaults to the whole slot. `SUF2_LOADER_SIZE` must be a
multiple of 128 KiB; the other boundaries are derived in
[suf2_stm32h7.cmake](suf2_stm32h7.cmake). Changing them requires rebuilding
both loader and application.

The update request from blink uses RTC backup registers `BKP0R`/`BKP1R`,
which survive a software reset. The loader clears them when it reads them.

Updates stream into the single application slot through a one-sector RAM
cache. There is no A/B slot or rollback to the previous image.

## Known limitations

- **Power loss during programming.** STM32H7 flash stores 32-byte words with
  ECC. A word interrupted while being programmed can hold a double-bit ECC
  error, and reading it bus-faults. If this hits the META sector or the
  application vector table, the loader may fault before reaching SUF2BOOT.
  Recover by reprogramming the loader over ST-LINK and running a mass erase
  if needed.
- **Erase stalls.** Erasing and programming a 128 KiB sector stalls the CPU
  for up to about two seconds. USB transfers pause meanwhile; hosts normally
  retry.
- **Verification time.** Every boot authenticates the manifest and hashes the
  installed image, so boot time grows with image size.
- **No platform protection.** RDP, write protection and secure access mode
  are not configured, and the loader is not authenticated by an earlier stage.

## Hardware status

On one NUCLEO-H753ZI, the loader has been programmed over ST-LINK and
enumerates as SUF2BOOT. Blink's image and an uncommitted journal taken from
`blink.suf2` were then programmed over ST-LINK. On reset, the loader:

- authenticated the retained manifest and verified the installed image;
- wrote the commit record;
- booted blink, which printed its banner and toggled its LED.

Typing `u` returned to SUF2BOOT, and a following plain reset booted blink
again. Copying a package through SUF2BOOT, the blue-button entry and package
rejection have not yet been exercised on hardware.
Use the [STM32 hardware test plan](../../../docs/tests/stm32-hardware-test-plan.md)
to test package copying and button entry, and the broader
[manual checklist](../../README.md#manual-bootloader-validation) before relying
on this demo.

## Custom builds and source guide

For direct CMake use:

```sh
cmake -S firmware/boards/stm32h7 -B build/stm32h753 -G Ninja
cmake --build build/stm32h753
```

Build only the loader with `--target suf2_loader`, or only the example with
`--target blink`. Key, product and family options match the RP2 demo; see the
[developer build guide](../../../docs/implementers/building-demos.md).

- [Bootloader guide](suf2-boot/README.md): flow, flash store and USB.
- [Blink guide](blink/README.md): example application and update request.
- [Board support](common/board.h): LEDs, button, console and update request.
- [Linker script template](stm32h7.ld.in) and
  [toolchain file](arm-none-eabi.cmake).

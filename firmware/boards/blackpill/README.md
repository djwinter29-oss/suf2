# SUF2 on the WeAct STM32F411CEU6 Black Pill V2

This experimental port targets the WeAct STM32F411CEU6 Black Pill V2. It
builds an authenticated-update loader and a blink application; the KEY button
can request SUF2 update mode. Limited manual signed-only and fully encrypted
(`all`) update-path tests have been completed on one board; this is not product
qualification, security review, or broad hardware validation. See the
[hardware test report](../../../docs/tests/records/2026-12-03-stm32-update-hardware.md).

The loader uses the chip's 25 MHz HSE for an 84 MHz system clock and the
48 MHz USB clock. It uses CMSIS register definitions, not STM32Cube HAL, and
keeps its boot flow in this board's `suf2-boot/src/main.c`. That entry point is
intentionally separate from the STM32H7 copy so the board demos can evolve
independently. The loader reuses the RP2 receiver/USB glue and example Mbed TLS
crypto/key ports.

## Build

Install the [firmware prerequisites](../../README.md#getting-the-libraries):
the Arm embedded toolchain, CMake, Ninja, Python and `cryptography`.
From the repository root:

```sh
tools/firmware/build.sh blackpill
```

The build runner fetches `mbedtls`, `tinyusb`, `CMSIS_5` and
`cmsis_device_f4` submodules when missing.

| Image | Output | Purpose |
| --- | --- | --- |
| SUF2 loader | `build/blackpill/blackpill.bin` and `.elf` | Initial programming at `0x08000000` |
| Signed blink application | `build/blackpill/blink.suf2` | Install through SUF2BOOT |

Default development builds use intentionally public test keys. They exercise
the update flow only; never use them in a product or publish key-bearing
binaries. Release builds explicitly exclude AES master keys and package a
signed, unencrypted blink application.

## Hardware and update selection

| Signal | Pin | Behavior |
| --- | --- | --- |
| KEY user button | PA0 | Active-low; held for 30 ms at reset enters SUF2 update mode |
| User LED | PC13 | Active-low; off in loader update mode, blinks in the example app, and lights solid on fatal startup errors |
| USART2 console TX/RX | PA2 / PA3 | 115200 baud; type `u` in blink to request update mode |
| USB OTG FS D− / D+ | PA11 / PA12 | USB mass-storage update drive |
| USB VBUS sense | Not routed to PA9 | The controller uses no-sense mode; connector VBUS supplies board power |
| BOOT0 button | BOOT0 | Separate STM32 ROM-recovery control; not the SUF2 selector |

Blink stores a one-shot request in RTC backup registers and resets. The loader
consumes and clears it before exposing SUF2BOOT. Holding KEY during reset
offers the same entry path. Neither action bypasses package authentication.

## Flash layout

The default layout is for the 512 KiB STM32F411CEU6. Its erase sectors are
nonuniform: sectors 0–3 are 16 KiB, sector 4 is 64 KiB, and sectors 5–7 are
128 KiB.

| Region | Address | Size | Contents |
| --- | --- | --- | --- |
| Loader | `0x08000000` | 128 KiB | Startup, loader and trusted public key; sectors 0–4 |
| META | `0x08020000` | 128 KiB | Retained signed manifest and commit journal; sector 5 |
| Application slot | `0x08040000` | 256 KiB | Installed application; sectors 6–7 |

The receiver programs the application in bounded 32-bit words and lazily
erases each application sector before its first write. This avoids an
application-sized RAM cache on the F411's 128 KiB SRAM. The signed image is
verified before commit and again on every boot. An interrupted update does not
boot the partially written slot; recover through the loader's USB update mode
or the STM32 ROM recovery path.

These are demo defaults, not format requirements. CMake rejects layouts that
exceed the two application sectors. Any layout change requires rebuilding the
loader and application together.

## Provisioning and recovery

Connect an ST-LINK probe and build the loader first. Review the command before
programming:

```sh
tools/firmware/flash.sh blackpill --dry-run
tools/firmware/flash.sh blackpill
```

The command uses OpenOCD's `interface/stlink.cfg` and
`target/stm32f4x.cfg` to program the loader ELF. It does not configure option
bytes, readout protection or irreversible security settings. Do not connect
or flash a board until you have explicitly decided to do so.

After provisioning, enter update mode by holding KEY through reset, or use:

```sh
tools/firmware/flash.sh blackpill --blink
```

The dated report records signed-only and fully encrypted package cases,
including USB enumeration, application handoff and KEY recovery on one board.
The encrypted test used a local development loader and public test keys; it
does not apply to released loaders, which exclude AES master keys. Flash
interruption and broader board/revision coverage remain untested. BOOT0 remains
available for the chip's ROM recovery. Do not mistake a cross-build, package
check or dry run for hardware validation. Use the
[STM32 hardware test plan](../../../docs/tests/stm32-hardware-test-plan.md)
for further testing.

## Known limitations

- The port uses one application slot; it does not provide A/B rollback.
- The loader and application are not protected by a hardware secure-boot
  chain; the SWD/debug path remains available.
- The default development signing key is public, so it provides no trusted
  publisher authorization.
- Flash operations, USB retries, timing and reset behavior require validation
  on the exact board revision before product use.
- The SUF2 format is stable, but this demo is not product-qualified. See the [security design](../../../docs/security/security-design.md)
  and [implementation status](../../../docs/project/implementation-status.md) for broader assurance limits.

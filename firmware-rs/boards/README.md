# SUF2 Rust board demos

Rust mirrors of the C board demos in [`firmware/boards/`](../../firmware/boards/),
built on the [`suf2`](../suf2/) firmware authentication library. This is a separate Cargo
workspace so the host-testable library stays free of board dependencies.

Status: **build-verified, with limited manual hardware tests.** Only the Black
Pill, the NUCLEO-H753ZI, the RP2040, the RP2350 and the ESP32-S3 boot check
have run on hardware; the
[Black Pill](../../docs/tests/records/2026-12-05-stm32-update-hardware-rust-blackpill.md),
[NUCLEO-H753ZI](../../docs/tests/records/2026-12-09-stm32-update-hardware-rust-h753.md),
[RP2040](../../docs/tests/records/2026-12-06-rp2-update-hardware-rust-rp2040.md),
[RP2350](../../docs/tests/records/2026-12-06-rp2-update-hardware-rust-rp2350.md)
and [ESP32-S3](../../docs/tests/records/2026-12-05-esp32s3-usb-update-hardware-rust-boot.md)
records give the exact scope. There are no host simulations or unit tests, as for the C demos. The demos use
the intentionally public test keys in [`secret/`](../../secret/) by default and
are not for products. Platform protection of the loader is outside this demo,
as in the C demo.

The [board boot-chain recommendations](../../docs/implementers/building-demos.md#7-plan-boot-chain-hardening)
cover both C and Rust targets. They are advisory; startup, image construction
and protected recovery need separate qualification for each implementation.

Each loader owns its `src/update/` (collection, journal and installed-image
verification, mirroring the C demo's `receiver.c`, `image_verify` and journal;
the journal layout is compatible) and its `src/port.rs`. Copies are intentional
so a board can change them independently.

| Path | Purpose |
| --- | --- |
| [`rp2/suf2-boot/`](rp2/suf2-boot/) | `suf2-boot-rp2`: loader for RP2040 and RP2350 with USB mass-storage drive **SUF2BOOT**, boot flow and hand-off. |
| [`rp2/blink/`](rp2/blink/) | `suf2-blink-rp2`: example application for both chips, linked at the application slot. |
| [`stm32h7/suf2-boot/`](stm32h7/suf2-boot/) | `suf2-boot-stm32h7`: loader for NUCLEO-H753ZI. Register-level, no HAL; reuses the RP2 loader, key and USB files. |
| [`stm32h7/blink/`](stm32h7/blink/) | `suf2-blink-stm32h7`: example application (yellow LED, `u` on the ST-LINK console or the user button requests an update). |
| [`blackpill/suf2-boot/`](blackpill/suf2-boot/) | `suf2-boot-blackpill`: loader for the WeAct STM32F411 Black Pill; shares build and USB glue with the STM32H7 loader. |
| [`blackpill/blink/`](blackpill/blink/) | `suf2-blink-blackpill`: example application (LED; `u` on USART2 or the KEY button requests an update). |
| [`esp32s3/boot/`](esp32s3/boot/) | `suf2-boot-esp32s3`: staticlib holding the Rust SUF2 boot decision, linked into the ESP-IDF second-stage bootloader; a separate workspace (`esp` Rust toolchain). |
| [`esp32s3/blink/`](esp32s3/blink/) | `suf2-blink-esp32s3`: example application for the ESP32-S3 profile. |

The RP2 crates select the chip by build target. On ESP32-S3 the second stage is
a hybrid: the ESP-IDF C bootloader still does chip initialization, partition-table
parsing, image-format checks and mapping/starting the application, and the
Rust staticlib authenticates the committed image with the shared receiver and
update crates. The USB recovery app stays in C.

## Build everything like the C demos

```sh
tools/firmware/rust-build.sh [--clean] [--key FILE] [--no-sign] [rp2040|rp2350|stm32h753|blackpill|esp32s3|all]
```

Each board gets `build/rust-<board>/`, mirroring `build/<board>/` of the C build:

- `<board>.{elf,uf2,hex,bin}`: the loader (`esp32s3.*` is the second-stage
  bootloader, flashed at `0x0`; the STM32 loaders are programmed at `0x08000000`
  over ST-LINK), plus `partition-table.bin` for the ESP32-S3.
- `blink.{elf,bin,hex}`: the example application (for the ESP32-S3 the HEX uses
  the `0x42000000` execution-window address).
- `blink.suf2`: signed only; `blink-encrypted.suf2`: signed and fully encrypted
  for master key ID 1 (`secret/master-key.pem`, the published test key).

Packages are signed with the public test key unless `--key` is given; a different
key also needs the matching trusted public key passed to the loader build through
`SUF2_SIGNING_KEY`. Intermediate Cargo output stays in `build/rust-<board>/cargo/`.
The script never flashes. [`tools/firmware/lib/elf_image.py`](../../tools/firmware/lib/elf_image.py) converts
ELF files to UF2, HEX and BIN. UF2 and HEX of loaders are for programming tools,
not SUF2 packages. The sections below describe the underlying manual steps.

## Build the RP2350 and RP2040 demos

Install Rust with the `thumbv8m.main-none-eabihf` (RP2350) and
`thumbv6m-none-eabi` (RP2040) targets and Python with
`cryptography` (used to turn the key files into Rust sources). From this
directory:

```sh
# RP2350 (default target)
cargo build --release
# RP2040
cargo build --release --target thumbv6m-none-eabi -p suf2-boot-rp2 -p suf2-blink-rp2
```

Outputs go to the repository's `build/rust-boards/<target>/release/`:
`suf2-boot-rp2` (loader ELF) and `suf2-blink-rp2` (application ELF).
Chip defaults follow the C demo: RP2040 has 2 MiB flash, product `SUF2RP2040`
and family `0xe48bff56`; RP2350 has 4 MiB, `SUF2RP2350` and `0xe48bff59`.
The RP2040 loader starts with the 256-byte W25Q080 boot2 stage.

Build options are environment variables read by the loader and blink build
scripts: `SUF2_FLASH_SIZE`, `SUF2_LOADER_SIZE`, `SUF2_MAX_IMAGE_SIZE`,
`SUF2_SIGNING_KEY` (`id:path`), `SUF2_DECRYPTION_KEYS` (`id:path`, or `none`),
`SUF2_PRODUCTION`, `SUF2_PRODUCT_NAME` and `SUF2_FAMILY_ID`. Both crates must be
built with the same layout values.

## Sign the application

The application ELF keeps physical flash addresses. The application base is
`0x10000000 + loader size + 4096` (default `0x10041000` on both chips). From the
repository root, for RP2350 (use the `thumbv6m-none-eabi` directory,
`SUF2RP2040` and `0xe48bff56` for RP2040):

```sh
cp build/rust-boards/thumbv8m.main-none-eabihf/release/suf2-blink-rp2 /tmp/blink.elf
tools/host/run_python.sh pack --input /tmp/blink.elf --output blink.suf2 \
  --key secret/signing-private.pem --product SUF2RP2350 --key-id 1 \
  --family 0xe48bff59 --base 0x10041000
```

Copy the loader to the board and the `.suf2` file to **SUF2BOOT** as described
for the [C demo](../../firmware/boards/rp2/README.md). Producing a UF2 of the
loader and flashing it are manual steps that this demo does not automate.

## Build and sign the STM32H753 demo

The STM32 crates are not default workspace members. From `firmware-rs/boards`:

```sh
cargo build --release --target thumbv7em-none-eabihf -p suf2-boot-stm32h7 -p suf2-blink-stm32h7
```

The loader occupies one 128 KiB sector (`SUF2_LOADER_SIZE`), the next sector holds
the install journal, and the application slot starts at `0x08040000`. Sign the
blink ELF (copy it to a file ending in `.elf`) with `--product SUF2STM32H7
--family 0x6db66082 --base 0x08040000`. Program the loader over ST-LINK and copy
the package to **SUF2BOOT** as for the [C demo](../../firmware/boards/stm32h7/README.md).
The build was verified here; it has not run on hardware.

STM32-specific differences: the USB serial is fixed (`SUF2-STM32H753`), a failed
session re-enumerates through the OTG soft-disconnect bit, the OTG_FS FIFO depth
(1024 words) and endpoint count (9) are unverified, and the boot path does not
separately check that the manifest covers the vector table (the installed image is
still fully verified before hand-off).

## Build and sign the Black Pill demo

```sh
cargo build --release --target thumbv7em-none-eabihf -p suf2-boot-blackpill -p suf2-blink-blackpill
```

Layout matches the [C demo](../../firmware/boards/blackpill/README.md): 128 KiB
loader, a 128 KiB journal sector and the application slot at `0x08040000`. Sign
with `--product BLACKPILL --family 0x6db66083 --base 0x08040000`. As in the C
demo there is no RAM sector cache: a slot sector is erased when a session first
writes to it and then programmed by word. The OTG_FS FIFO
depth (320 words) and endpoint count (4) come from the reference manual and the
USB serial is fixed (`SUF2-BLACKPILL`).

## Build the ESP32-S3 Rust boot check

A Rust-only ESP-IDF project in [`esp32s3/idf/`](esp32s3/idf/) builds a
second-stage bootloader whose SUF2 boot decision is the Rust crate in
[`esp32s3/boot/`](esp32s3/boot/); IDF still does chip init and image loading.
It is independent of the C build under `firmware/`, which is unchanged. It needs
the fetched ESP-IDF (`IDF_PATH`, default `firmware/lib/esp-idf`, with
`install.sh esp32s3` run) and the Xtensa toolchain below:

```sh
tools/firmware/rust-build.sh esp32s3 [-- -DSUF2_TRUSTED_KEYS=ID:PATH -DSUF2_PRODUCTION=ON]
```

It writes `build/rust-esp32s3/esp32s3.{elf,uf2,hex,bin}` and
`partition-table.bin`, and never flashes. Key tables for all Rust demos come from
[`tools/firmware/lib/suf2_keys_rust.py`](../../tools/firmware/lib/suf2_keys_rust.py).
The USB recovery app is still built from the C project.

Flash with `tools/firmware/rust-flash.sh <board> [--blink [--encrypted]]`, which
takes the same options as `flash.sh` and reads `build/rust-<board>/`. The Rust
ESP32-S3 build has no recovery app to receive packages.

The bootloader links and fits its slot, and a limited manual test ran it on
hardware with the C recovery app (see the record above).
Only the first trusted key is passed to the crate;
The boot check needs no AES key: the specification has the loader verify the
retained signed manifest and the installed plaintext digests on every boot, and
the installed image is stored decrypted. Encrypted packages are decrypted by the
C USB recovery app, which holds the master key. The RP2040, RP2350, STM32H753
and Black Pill Rust loaders decrypt in the loader itself (`SUF2_DECRYPTION_KEYS`,
at most one master key; the published test key by default).

## Build and sign the ESP32-S3 blink application

This is a separate workspace in [`esp32s3/`](esp32s3/). It needs the Xtensa
Rust toolchain (`espup install --targets esp32s3`, then source `~/export-esp.sh`)
and `espflash`. The C [ESP32-S3 guide](../../firmware/boards/esp32s3/README.md)
still provides the second-stage bootloader and SUF2BOOT recovery.

```sh
cd firmware-rs/boards/esp32s3
cargo build --release
espflash save-image --chip esp32s3 --flash-size 4mb \
  ../../../build/rust-esp32s3-cargo/xtensa-esp32s3-none-elf/release/suf2-blink-esp32s3 \
  ../../../build/rust-esp32s3-cargo/xtensa-esp32s3-none-elf/release/blink.bin
```

Sign the complete image as one region at the execution window base, as for the C
blink (`--base 0x42000000 --product SUF2ESP32S3 --family 0xc47e5767`), and copy
the package to SUF2BOOT. Behavior mirrors the C blink: WS2812 on GPIO48, and `u`
on UART0 or holding BOOT for one second requests recovery. The request is
written to the bootloader's custom RTC area at an address derived from the
pinned ESP-IDF source (top of RTC fast RAM minus the 24-byte retain structure).
That address and the espflash image header are build-checked only; confirm them
with the [hardware test plan](../../docs/tests/esp32s3-hardware-test-plan.md)
before relying on them.

## CI and releases

[Firmware validation](../../.github/workflows/firmware-validation.yml) runs
`tests/runner/run_rust_tests.sh` and builds every board's loader and signed
blink with `SUF2_DECRYPTION_KEYS=none`. It checks that the signed package passes
the native C verifier, that the loader embeds the trusted key and no AES master
key, and that a production build refuses the published test key, then uploads
`suf2-rust-dev-<board>`. The [release workflow](../../.github/workflows/release-firmware.yml)
builds the same loaders trusting the release public key, signs blink with
`tools/release/firmware_release.py sign --flavor rust` and publishes
`suf2-firmware-rust-v<version>-<board>.zip` next to the C archives. CI builds are
not hardware tests. The ESP32-S3 job installs the Xtensa toolchain with `espup`.

## Differences from the C demo

- The USB serial number is fixed (`SUF2-RP2350` or `SUF2-RP2040`) rather than the unique board ID.
- The host is detected as gone through the USB device state, not SCSI eject.
- A failed session re-enumerates by toggling the USB pull-up.
- There is no security-version floor, as in the C demo.
- The loader holds no heap; the package block table is sized by
  `MAX_PACKAGE_BLOCKS` (default 4200) in the loader's `build.rs`.

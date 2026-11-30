# SUF2 RP2 loader

One CMake project builds the loader and blink example for both RP2040 and
RP2350. Select the chip with `SUF2_BOARD`; use separate build directories:

```sh
cmake -S firmware/boards/rp2 -B build/rp2040 -G Ninja -DSUF2_BOARD=rp2040
cmake --build build/rp2040
cmake -S firmware/boards/rp2 -B build/rp2350 -G Ninja -DSUF2_BOARD=rp2350
cmake --build build/rp2350
```

| Chip | Default board | Platform | Flash | App vector offset |
| --- | --- | --- | --- | --- |
| RP2040 | `pico` | `rp2040` | 2 MB | `0x100` |
| RP2350 | `pico2` | `rp2350-arm-s` | 4 MB | `0` |

The default chip is RP2040. For another board, set `PICO_BOARD` and, if needed,
`SUF2_FLASH_SIZE`. The board must match the selected chip. RP2350 RISC-V builds
are not supported. After upgrading from the old board folders, run
`tools/firmware/build.sh all --clean` to recreate their build caches.

RP2040 has no hardware secure boot. The RP2350 build does not enable secure
boot or program OTP. See the [security limits](../../README.md#security-limits).

| Path | Contents |
| --- | --- |
| `CMakeLists.txt` | chip selection, SDK defaults, loader and example targets |
| `suf2_rp2.cmake` | flash layout, key table, `suf2_rp2_add_loader()` and `suf2_rp2_add_app()` |
| [suf2_board_config.h.in](suf2_board_config.h.in) | shared generated layout, provisioning metadata and update-request definitions |
| `pico_sdk_import.cmake` | uses the pico-sdk submodule unless `PICO_SDK_PATH` is set |
| [suf2-boot/](suf2-boot/README.md) | bootloader, flash/USB adapters and crypto port |
| [blink/](blink/README.md) | example application that runs under the loader |

Build either target independently after configuring:

```sh
cmake --build build/rp2040 --target suf2_loader
cmake --build build/rp2040 --target blink
```

The default development build produces two deployable images at the build root:

| RP2040 | RP2350 | Install on |
| --- | --- | --- |
| `build/rp2040/rp2040.uf2` | `build/rp2350/rp2350.uf2` | The chip's ROM BOOTSEL drive |
| `build/rp2040/blink.suf2` | `build/rp2350/blink.suf2` | The loader's SUF2BOOT drive |

1. Hold BOOTSEL while connecting a board with no installed application, then
   copy its loader UF2 to the ROM drive.
2. The board restarts as **SUF2BOOT**. Copy `blink.suf2` to that drive.
3. After successful authentication and installation, the loader restarts and
   runs blink. Type `u` on blink's USB serial port to return to SUF2BOOT.

The loader is an application bootloader entered after ROM/SDK startup, not
a replacement for the chip's ROM or the SDK's flash startup code.
The development build signs blink with the intentionally public test key;
never use that trust configuration for a product. Set `SUF2_SIGNING_KEY` to
an empty value to skip development packaging, or use the build script's
`--no-sign` option. Signing is still required to install an application.

ELF, BIN and linker-map intermediates stay under `suf2-boot/` and `blink/`
inside the selected build directory. HEX and disassembly copies are not
generated. After switching from the previous output layout, use `--clean`
with the build script to remove obsolete artifacts.

How it works, and how to build, is in the [firmware README](../../README.md).
The portable block, manifest, crypto/key-port and FAT16 contracts live in
[firmware/suf2](../../suf2); only external APIs are under `include/suf2/`.
Collection, image checks and installation/journaling are private modules in
this board's [demo bootloader](suf2-boot/README.md).

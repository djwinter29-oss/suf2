# SUF2 bootloader (STM32H753)

This folder contains the STM32H753 boot flow, flash store, application
handoff and USB descriptors. It uses the portable block-processing,
manifest-authentication and FAT16 APIs in [firmware/suf2](../../../suf2).

Only STM32-specific code lives here. The loader's CMake source list reuses
these RP2 demo files unchanged, because they do not touch hardware:

- receiver collection and [image verification](../../rp2/suf2-boot/src/update/);
- [mass-storage glue](../../rp2/suf2-boot/src/usb/msc.c);
- the example Mbed TLS backend and bundled-key and disk-write
  [ports](../../rp2/suf2-boot/src/port/).

Headers in this folder's `src/` come first on the include path, so the shared
code uses the STM32 `flash_store.h`, `app_handoff.h` and `tusb_config.h`.

- [main.c](src/main.c): boot/update flow, status text, LEDs and USB clock
  setup. OTG_FS runs in full-speed device mode on PA11/PA12, clocked from
  HSI48 trimmed to USB start-of-frame by the CRS. The internal USB regulator
  is enabled and VBUS sensing uses PA9.
- [app_handoff.c](src/boot/app_handoff.c): checks the application's initial
  stack pointer (DTCM, AXI SRAM, SRAM1–4) and Thumb reset vector inside the
  slot, then deinitializes the board, clears pending interrupts, sets `VTOR`
  and jumps.
- [flash_store.c](src/storage/flash_store.c): bank-aware sector erase and
  32-byte flash-word programming with read-back checks, a one-sector RAM
  cache, and the META journal and commit record. A sector is erased only
  when a programmed word must change.
- [usb/](src/usb/): TinyUSB configuration (mass storage only) and descriptors.
  The serial number is the chip's 96-bit unique ID.

Board helpers shared with blink (LEDs, button, SysTick, USART3 console and the
RTC backup-register update request) live in [common/](../common/).

The META sector uses the RP2 demo's journal layout, scaled to the 32-byte
flash word, with the commit record in the sector's last word. Starting an
update erases META first, so a partly written application can never pass the
boot check. Finishing an update flushes the cache and verifies the installed
regions against the authenticated manifest. Only then does it write the
journal and commit record. Every boot authenticates the retained manifest
and hashes the installed bytes afresh.

Build only the loader after configuring the [STM32H7 project](../README.md):

```sh
cmake --build build/stm32h753 --target suf2_loader
```

Protection of the loader, bundled key and policy is a platform
responsibility. This demo leaves RDP, write protection and the debug port
unconfigured. See the [platform requirements](../../../../docs/implementers/platform-integration.md).

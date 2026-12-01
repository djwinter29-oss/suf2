# Blink example (STM32H753)

An application linked at the start of the SUF2 application slot,
`0x08040000`. It toggles the yellow LED (LD2) every 250 ms and prints a
banner on the ST-LINK virtual COM port at 115200 baud. Typing `u` there, or
pressing the blue user button (B1) for 30 ms when `SUF2_UPDATE_BUTTON` is
enabled (the default), writes the update request to the RTC
backup registers and resets into SUF2BOOT.

Build only the app after configuring the [STM32H7 project](../README.md):

```sh
cmake --build build/stm32h753 --target blink
```

The deployable image is `build/stm32h753/blink.suf2`. Copy it to
**SUF2BOOT**; do not program the intermediate ELF or BIN directly. Both
the build script and direct CMake builds sign the example with the published
test key by default. An empty `SUF2_SIGNING_KEY` disables packaging; it does
not enable unsigned installation.

The loader hands over with interrupts masked, `VTOR` pointing at this image
and the CPU on its 64 MHz HSI reset clock. Blink's startup code re-runs
`SystemInit`, then [blink.c](blink.c) starts SysTick and unmasks interrupts through
the shared [board helpers](../common/board.h).

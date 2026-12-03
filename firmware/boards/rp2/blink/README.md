# Blink example

An application linked for the SUF2 application slot. It blinks the board LED;
typing `u` on its USB serial port or holding BOOTSEL for one second while blink
is running requests a reboot into SUF2 update mode. After a button request, let
go of BOOTSEL when prompted so the chip ROM does not take over the reset.

Configure through the [RP2 project](../README.md), then build the app:

```sh
cmake --build build/rp2040 --target blink
```

The deployable image is `build/<board>/blink.suf2`. Copy it to **SUF2BOOT**,
not the ROM BOOTSEL drive. After verification and installation, the loader
reboots into blink. The ELF and BIN remain under `build/<board>/blink/`.
Holding BOOTSEL while resetting or connecting the board still enters the chip's
ROM downloader instead of SUF2 update mode.

The [build script](../../../../tools/firmware/build.sh) selects the chip and
both direct CMake and scripted development builds sign the example with the
published test key by default. An empty `SUF2_SIGNING_KEY` disables packaging;
it does not enable unsigned installation. See the
[firmware guide](../../../README.md#writing-your-own-application) for your
own application's integration.

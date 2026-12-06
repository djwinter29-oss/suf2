# Rust Pico (RP2040) hardware test report — 2026-12-06

This records the experimental Rust loader and blink app
(`firmware-rs/boards/rp2/`, built for `rp2040`) on a Raspberry Pi Pico,
following the [RP2 hardware test plan](../rp2-hardware-test-plan.md). It is
separate from the C loader's [2026-12-03 report](2026-12-03-rp2-update-hardware.md).

## Test setup

- Board: Raspberry Pi Pico (RP2040). Exact board revision was not recorded.
- Loader: `build/rust-rp2040/rp2040.uf2`, SHA-256
  `db2d4aca3702cec9868d01967bb4042fef1501b1fdf2beabcf77d6dc048228e5`, built by
  `tools/firmware/rust-build.sh rp2040` from commit `47387bb` with a clean
  working tree apart from this record. The default build uses the published
  development signing and test master keys, which provide no product trust or
  confidentiality. The USB descriptor reported manufacturer `SUF2 project`,
  product `SUF2 Loader` and serial `SUF2-RP2040`. `INFO_SUF2.TXT` was not read.
- Packages: built by the same script from the matching `blink.elf`.
  - Signed-only `blink.suf2`, SHA-256
    `b4b2d588522cbae0d7a2df7d812973a19100effa03bc792f727300a5aa5127b5`.
  - Encrypted (`all`) `blink-encrypted.suf2`, SHA-256
    `110a7dfe7b98106e861bd1e721e71eb0c2bcd7bc21073ddc72dcfa1020089784`.
- Connections: one USB cable from the Pico to the host, used for BOOTSEL
  provisioning and SUF2BOOT. A Raspberry Pi Debug Probe (`2e8a:000c`) was
  attached to the host but was not used. No UART console was connected.
- Host: Linux, Python 3.13.5, rustc 1.100.1.

## Loader provisioning

The Pico was already in BOOTSEL mode (`2e8a:0003`, drive `RPI-RP2`, UF2
bootloader v3.0). The loader UF2 was copied to the drive, mounted by hand with
`mount` because the desktop auto-mount was unavailable, instead of using
`tools/firmware/rust-flash.sh`. The board re-enumerated as `1209:0001` with a
**SUF2BOOT** drive. Its `STATUS.TXT` read `Ready: copy a .suf2 file to this
drive`, `Update mode reason: no application installed`, `Installed package: none`.

## Package cases

Each package was copied to SUF2BOOT with `cp` and `sync`.

1. Signed-only: SUF2BOOT disappeared from the host and no USB device
   remained. The tester reported the LED blinking fast (more than ten times a
   second). The blink app toggles the LED every 25 ms, so this rate is expected;
   the C app blinks more slowly. After the tester held BOOTSEL for at least one
   second and released it, the LED stopped, SUF2BOOT returned and mounted, and
   `STATUS.TXT` reported `Update mode reason: requested by the application`
   and installed package ID `068fde11479d9e4229134d973343c083`.
2. Encrypted (`all`), on the same loader without reprovisioning: same
   observations. The installed package ID in `STATUS.TXT` became
   `8e28dbdc24d113df7c82dfdda4d03378`.

## Results

| Target | Package | LED blinks | SUF2BOOT disappears in app | BOOTSEL returns to SUF2BOOT | Result |
| --- | --- | --- | --- | --- | --- |
| Pico / RP2040 (Rust loader) | Signed-only | Confirmed by tester | Confirmed | Confirmed by tester; mount and `STATUS.TXT` verified | Pass |
| Pico / RP2040 (Rust loader) | Encrypted (`all`) | Confirmed by tester | Confirmed | Confirmed by tester; mount and `STATUS.TXT` verified | Pass |

## Scope

Target stack/heap measurement at maximum supported reception load: **Not run**.
Failure, storage and interruption cases (invalid signature, invalid encrypted
tag, B39–B41, interrupted write, pending commit replay): **Not run**.

These are manual signed-only and fully encrypted update-path tests of one
board with a local development Rust loader. The blink rate was not measured,
and no USB-serial or SWD observation of the application was taken. The tests do
not establish the failure, storage or interruption cases, behavior of the C or a
released loader, the RP2350, security assurance or product qualification.

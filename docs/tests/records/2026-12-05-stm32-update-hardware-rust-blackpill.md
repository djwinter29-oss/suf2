# Rust Black Pill V2 hardware test report — 2026-12-05

This records the experimental Rust loader and blink app
(`firmware-rs/boards/blackpill/`) on the Black Pill, following the
[STM32 hardware test plan](../stm32-hardware-test-plan.md). It is separate
from the C loader's [2026-12-03 report](2026-12-03-stm32-update-hardware.md).

## Test setup

- Board: WeAct Black Pill V2, STM32F411CEU6 (OpenOCD device ID `0x10006431`,
  512 KiB flash). Exact PCB revision was not recorded.
- Loader: Rust loader `build/rust-blackpill/blackpill.elf`, SHA-256
  `bf690bf5adf68b74cd8eeefc8b3ef1273cf7a1b68242fe49f888107c2ddd0f00`, built by
  `tools/firmware/rust-build.sh blackpill` from commit `bd40a09` with a clean
  working tree apart from this record. The loader keeps its LED dark except
  after a failed session, so any LED activity in this report comes from the
  application. `INFO_SUF2.TXT` reported `SUF2 loader 0.1.0 for blackpill
  (Rust)`, product `BLACKPILL`, family `0x6db66083`, application base
  `0x08040000`, trusted signing key ID 1, AES-256-GCM packages accepted,
  development build. USB serial `SUF2-BLACKPILL`.
- Packages: built by the same script from the matching `blink.bin` with the
  published development keys, which provide no product trust or
  confidentiality. Key material is not recorded.
- Connections: Raspberry Pi Debug Probe over SWD (USB ID `2e8a:000c`, CMSIS-DAP)
  for programming, and the board's USB OTG FS connector for SUF2BOOT
  (`1209:0001`, `/dev/sdb`). No UART console was connected. This differs from
  the plan, which uses ST-LINK.
- Host: Linux, Python 3.13.5, rustc 1.100.1, OpenOCD
  0.12.0+dev-snapshot (2026-02-16-16:07).

## Loader provisioning

Main flash was mass-erased and the loader programmed over the Debug Probe with
OpenOCD; it reported `Verified OK`:

```sh
openocd -f interface/cmsis-dap.cfg -f target/stm32f4x.cfg \
  -c "adapter speed 1000" -c init -c halt -c "stm32f4x mass_erase 0" \
  -c "program build/rust-blackpill/blackpill.elf verify" -c "reset run" -c exit
```

Option bytes and read protection were not changed. The board
re-enumerated as `SUF2 loader (blackpill)`, and `STATUS.TXT` reported
`Update mode reason: no application installed` and `Installed package: none`.

Before this erase, a previously installed image reported
`the installed application failed verification` with installed package ID
`fef018bfd097e4d2ee20630c06146d9b`, which is the ID the C report recorded for
its encrypted package. The cause was not investigated.

## Signed-only package

`build/rust-blackpill/blink.suf2` had SHA-256
`9821e7314206328fc48d213233e47593caeb2070385917b4fc3bbe4376171866`. The image
bytes appear in plaintext in the package. It was copied to SUF2BOOT, mounted
with `sudo -A mount -o uid=… /dev/sdb`, and synced:

```sh
cp build/rust-blackpill/blink.suf2 /mnt/suf2boot/ && sync
```

SUF2BOOT then disappeared from `lsusb` and `lsblk`.
The tester confirmed that the LED blinked, then held KEY (PA0); the flashing
stopped. SUF2BOOT returned as `1209:0001` on `/dev/sdb` and mounted as VFAT.
`STATUS.TXT` reported `Update mode reason: requested by the application` and
installed package ID `8192e56d92ea09fe88e2ec9d867c5ac4`.

## Fully encrypted (`all`) package

With the same loader, not reflashed, `blink-encrypted.suf2` (SHA-256
`25dc5e5a772ee79cf55be27ed5445b3b5f935d042cc7247993ad1091ca4f6429`, built with
`--encrypt all`; the image bytes do not appear in plaintext) was copied the
same way. SUF2BOOT disappeared and the tester confirmed that the LED started
flashing. After the tester pressed KEY the flashing stopped. SUF2BOOT returned
and mounted, and `STATUS.TXT` reported `Update mode reason: requested by the
application` and installed package ID `26bd077a46ff2922c2ce40fbca47b5e0`.

## Results

| Target | Package | LED blinks | SUF2BOOT disappears in app | KEY returns mountable SUF2BOOT | Result |
| --- | --- | --- | --- | --- | --- |
| Black Pill V2 / Rust loader | Signed-only | Confirmed by tester | Confirmed | Confirmed by tester; mount and `STATUS.TXT` verified | Pass |
| Black Pill V2 / Rust loader | Encrypted (`all`) | Confirmed by tester | Confirmed | Confirmed by tester; mount and `STATUS.TXT` verified | Pass |

## Scope

Target stack/heap measurement at maximum supported reception load: **Not run**.

These are manual signed-only and fully encrypted update-path tests of one
board with a local development Rust loader. The blink rate was not measured,
and no SWD observation of the application was taken. The tests do not
establish the failure, storage or interruption cases, behavior of the C or a
released loader, other boards, interrupted-flash recovery, security assurance
or product qualification.

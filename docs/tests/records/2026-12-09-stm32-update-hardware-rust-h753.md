# Rust NUCLEO-H753ZI hardware test report — 2026-12-09

This records the experimental Rust loader and blink app
(`firmware-rs/boards/stm32h7/`) on the NUCLEO-H753ZI, following the
[STM32 hardware test plan](../stm32-hardware-test-plan.md). It is separate
from the C loader's [2026-12-02 report](2026-12-02-stm32-update-hardware.md).

## Test setup

- Board: NUCLEO-H753ZI (STM32H753, OpenOCD reports 2048 KiB flash, dual
  bank). Exact board revision was not recorded.
- Loader: Rust loader `build/rust-stm32h753/stm32h753.elf`, SHA-256
  `9cabe65dc6894dc7029adec471edc2a1a95815965b41a2288e9aed4ac6596eab`, built by
  `tools/firmware/rust-build.sh stm32h753` from commit `98a5646` plus an
  uncommitted fix to `firmware-rs/boards/stm32h7/common/board.rs` (see
  [Defect found](#defect-found-and-fixed-during-the-run)).
  `INFO_SUF2.TXT` reported `SUF2 loader 0.1.0 for stm32h753 (Rust)`, product
  `SUF2STM32H7`, family `0x6db66082`, application base `0x08040000`, trusted
  signing key ID 1, AES-256-GCM packages accepted, development build. USB
  serial `SUF2-STM32H753`.
- Packages: built by the same script from the matching `blink.bin` with the
  published development keys, which provide no product trust or
  confidentiality. Key material is not recorded.
- Connections: on-board ST-LINK/V3 (CN1, `0483:374e`) for OpenOCD programming;
  user USB (CN13) to the same host for SUF2BOOT (`1209:0001`, `/dev/sdb`).
  No UART console was captured.
- Host: Linux, Python 3.13.5, rustc 1.98.1, OpenOCD
  0.12.0+dev-snapshot (2026-02-16-16:07). SUF2BOOT was mounted under another
  user's `/media` path, so packages were copied with `sudo -A cp` and synced.

## Defect found and fixed during the run

With the loader as committed, SUF2BOOT never appeared on CN13. The B1 path
did enter update mode (the application stopped), but the loader then hung in
the `synopsys-usb-otg` core soft-reset wait (`bus.rs:448`, `GRSTCTL.CSRST`
stuck at `0x80000001`). This reproduced from a clean reset with B1 held, with
`HSI48`, the USB clock select, `PWR_CR3` USB33 and the OTG_FS clock all
enabled. On the same board and cable, the C loader enumerated SUF2BOOT, so
the hardware and cabling were not at fault.

The C loader's TinyUSB selects the on-chip FS PHY (`GUSBCFG.PHYSEL`) and
enables it (`GCCFG.PWRDWN`) before the core reset; the Rust USB driver with
the `fs` feature does neither. `usb_init()` in
`firmware-rs/boards/stm32h7/common/board.rs` now sets both bits after
enabling the OTG_FS clock. Enabling `PWRDWN` alone did not fix the hang; with
both bits set SUF2BOOT enumerated. The fix is a working-tree change and is
not yet reviewed or committed. The Black Pill loader has its own
`board.rs` and was not changed or retested.

While debugging, the target was halted, resumed and had a few OTG/RCC
registers read or written over SWD. The C loader was flashed temporarily for
the A/B check and the Rust loader was then reflashed. Option bytes and read
protection were not changed. The results below are from the fixed loader
after its final reflash, with no SWD access during the cases.

## Loader provisioning

The fixed loader was programmed over ST-LINK with
`tools/firmware/rust-flash.sh stm32h753` and reported `Verified OK`. The
installed application slot was not erased by this step. SUF2BOOT was entered
by holding B1 while pressing and releasing B2.

## Signed-only package

`build/rust-stm32h753/blink.suf2` had SHA-256
`1bd7c3f6412e090c484a4ed8745c0a7259e1e94d1bf719466937e272f95a2966`. It was
copied to SUF2BOOT and synced. SUF2BOOT then disappeared from `lsusb` and
`lsblk`. The tester confirmed that LD2 blinked, then held B1 while the
application ran; the blinking stopped. SUF2BOOT returned as `1209:0001` on
`/dev/sdb` and mounted as VFAT. `STATUS.TXT` reported
`Update mode reason: user button held at reset` and installed package ID
`527652754d1cb5217f292a88ed6ccc14`.

## Fully encrypted (`all`) package

With the same loader, not reflashed, `blink-encrypted.suf2` (SHA-256
`68e7a294f17b5511441dc8ad761a095656f40f019daae68e67b1e130066f01f0`, built with
`--encrypt all`) was copied the same way. SUF2BOOT disappeared and the tester
confirmed that LD2 blinked. After the tester held B1 the blinking stopped.
SUF2BOOT returned and mounted, and `STATUS.TXT` reported the same update-mode
reason and installed package ID `829166c5dac50cd18466483109f450ae`.

Because an earlier application was already installed, the blinking LED after
the encrypted copy is supported by the drive disappearing and a new installed
package ID, not by the LED alone.

## Results

| Target | Package | LED blinks | SUF2BOOT disappears in app | B1 returns mountable SUF2BOOT | Result |
| --- | --- | --- | --- | --- | --- |
| NUCLEO-H753ZI / Rust loader | Signed-only | Confirmed by tester | Confirmed | Confirmed by tester; mount and `STATUS.TXT` verified | Pass |
| NUCLEO-H753ZI / Rust loader | Encrypted (`all`) | Confirmed by tester | Confirmed | Confirmed by tester; mount and `STATUS.TXT` verified | Pass |

These pass only with the uncommitted `usb_init()` fix. The loader as
committed at `98a5646` failed: **SUF2BOOT never enumerated**.

## Scope

Not run: invalid-signature and invalid-tag rejection, B39–B41, interrupted
write and pending-commit replay cases, the reset-held entry path with an
installed valid application beyond the observations above, and target
stack/heap measurement at maximum supported reception load.

These are manual signed-only and fully encrypted update-path tests of one
board with a local development Rust loader. The blink rate was not measured.
They do not establish the failure, storage or interruption cases, behavior of
a released loader, other boards, security assurance or product qualification.

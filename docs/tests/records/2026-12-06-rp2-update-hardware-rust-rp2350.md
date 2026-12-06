# Rust Pico 2 (RP2350) hardware test report — 2026-12-06

This records the experimental Rust loader and blink app
(`firmware-rs/boards/rp2/`, built for `rp2350`) on a Raspberry Pi Pico 2,
following the [RP2 hardware test plan](../rp2-hardware-test-plan.md). It is
separate from the [Rust RP2040 report](2026-12-06-rp2-update-hardware-rust-rp2040.md)
and the C loader's [2026-12-03 report](2026-12-03-rp2-update-hardware.md).

## Test setup

- Board: Raspberry Pi Pico 2 (RP2350, reported by OpenOCD as rev 3, QSPI flash
  Puya P25Q32, 4096 KiB). Exact board revision was not recorded.
- Loader: `build/rust-rp2350/rp2350.uf2`, SHA-256
  `3bfdc927ba9f40c6939776233f0698b40baf55b660f3c24f0b3d53852d18d7d6`, built by
  `tools/firmware/rust-build.sh rp2350` from commit `47387bb`. The default build
  uses the published development signing and test master keys, which provide no
  product trust or confidentiality. `INFO_SUF2.TXT` reported
  `SUF2 loader 0.1.0 for rp2350 (Rust)`, product `SUF2RP2350`, family
  `0xe48bff59`, application base `0x10041000`, trusted signing key ID 1,
  AES-256-GCM packages accepted, development build. USB serial `SUF2-RP2350`.
- Packages: built by the same script from the matching `blink.elf`, after the
  blink fix described below.
  - Signed-only `blink.suf2`, SHA-256
    `66a57ec76560903a962ec52c25a8d0453f925da17eaee3a399c0886fa829aba9`.
  - Encrypted (`all`) `blink-encrypted.suf2`, SHA-256
    `da651ed9e10ea640d0858eaeb93a73cb613b0e10d16b96483c488a2a7ce3f74c`.
- Tested revision: commit `47387bb` plus the uncommitted blink fix in
  `firmware-rs/boards/rp2/blink/src/main.rs`; this report is the only other
  change. The loader sources are unchanged by the fix.
- Connections: one USB cable for BOOTSEL provisioning and SUF2BOOT. A Raspberry
  Pi Debug Probe (`2e8a:000c`, CMSIS-DAP) was attached over SWD for diagnosis
  and recovery only. No UART console was connected.
- Host: Linux, Python 3.13.5, rustc 1.100.1, OpenOCD
  0.12.0+dev-snapshot (2026-02-16-16:07).

## First attempt: blink app stopped (fail)

The first Rust blink build installed and ran, then stopped after roughly ten
seconds and did not return to SUF2BOOT on a BOOTSEL hold. This is a failure and
is not counted as a pass. Halting the core over SWD showed it spinning in
`request_update`, waiting for BOOTSEL to be released. The cause was in the
blink app: its BOOTSEL read overrides the QSPI chip-select pin using output
enable bits at shift 12, which is correct on the RP2040 but is the OUTOVER field
on the RP2350 (OEOVER is at bits 15:14). The app was driving CS low instead of
floating it, so the pin read as pressed. The fix selects the shift per chip.
The RP2040 build is unchanged.

Getting the board back to SUF2BOOT needed two steps outside the normal flow,
both authorized:

- Writing the update-request magic to the watchdog scratch registers over SWD
  and resetting did not enter SUF2BOOT. The cause was not investigated.
- The 4 KiB install-record sector at `0x10040000` was erased over SWD with
  OpenOCD (`flash erase_address 0x10040000 0x1000`). The loader was not touched.
  It then reported `no application installed`.

## Loader provisioning

The Pico 2 was in BOOTSEL mode (`2e8a:000f`, drive `RP2350`, UF2 bootloader
v1.1). The loader UF2 was copied to the drive, mounted by hand with `mount`
because the desktop auto-mount was unavailable, instead of using
`tools/firmware/rust-flash.sh`. The loader was flashed twice during the failed
attempt; it was not reflashed for the passing cases.

## Package cases (fixed blink app)

Each package was copied to SUF2BOOT with `cp` and `sync`.

1. Signed-only: SUF2BOOT disappeared from the host. The tester reported the LED
   blinking at about 10 Hz for the full 30 seconds watched. After holding
   BOOTSEL for at least one second and releasing it, the LED stopped, SUF2BOOT
   returned and mounted, and `STATUS.TXT` reported
   `Update mode reason: requested by the application` and installed package ID
   `f76920e3e9aec7e9e65bb3e62d6ec7c1`.
2. Encrypted (`all`), without reprovisioning the loader: same observations. The
   installed package ID in `STATUS.TXT` became
   `3c14116f49ab1f44f914200856e3f036`.

## Results

| Target | Package | LED blinks | SUF2BOOT disappears in app | BOOTSEL returns to SUF2BOOT | Result |
| --- | --- | --- | --- | --- | --- |
| Pico 2 / RP2350 (Rust loader, first blink build) | Signed-only | Stopped after about 10 s | Confirmed | Not achieved | Fail |
| Pico 2 / RP2350 (Rust loader) | Signed-only | Confirmed by tester, 30 s | Confirmed | Confirmed by tester; mount and `STATUS.TXT` verified | Pass |
| Pico 2 / RP2350 (Rust loader) | Encrypted (`all`) | Confirmed by tester, 30 s | Confirmed | Confirmed by tester; mount and `STATUS.TXT` verified | Pass |

## Scope

Target stack/heap measurement at maximum supported reception load: **Not run**.
Failure, storage and interruption cases (invalid signature, invalid encrypted
tag, B39–B41, interrupted write, pending commit replay): **Not run**.

These are manual signed-only and fully encrypted update-path tests of one board
with a local development Rust loader. The passing cases use a fixed blink app
that is not yet committed. The blink rate was not measured, and no USB-serial
observation of the application was taken. The tests do not establish the
failure, storage or interruption cases, behavior of the C or a released loader,
the RP2040 beyond its own report, security assurance or product qualification.

# Black Pill V2 hardware test report — 2026-12-03

## Test setup

- Board: WeAct Black Pill V2, STM32F411CEU6. Exact PCB revision was not
  recorded.
- Loader: the local development loader was already provisioned before the
  corrected retest; it had previously been programmed over SWD and reported
  `Verified OK` by OpenOCD. The loader was not reflashed during the retest.
- Loader/package configuration: product `SUF2LOCAL`, family `0x6db66083`,
  application base `0x08040000`, signing key ID 1. The local development
  loader also had test decryption key ID 1. Key material is intentionally not
  recorded; these published development fixtures do not provide product trust
  or confidentiality.
- Connections: Raspberry Pi Debug Probe over SWD (USB ID `2e8a:000c`) and
  the board's USB OTG FS connector for SUF2BOOT. No UART console was
  connected. SUF2BOOT enumerated as USB ID `1209:0001` and block device
  `/dev/sdb`.
- Host: Linux; distribution was not recorded. Python 3.13.5, CMake 3.31.6,
  Ninja 1.12.1, Arm GNU Toolchain 14.2.1, and OpenOCD
  0.12.0+dev-snapshot (2026-02-16-16:07).

## Signed-only package

The corrected `build/blackpill/blink.suf2` package had SHA-256
`c7e8cd86ce8ba6d6ffe4e0d7290812a4198ff622e4e63dc0c84355b2b088f566`.
It was copied using
`tools/firmware/flash.sh blackpill --app-only build/blackpill/blink.suf2`.
The loader verified and installed it, rebooted into the application, and
SUF2BOOT disappeared while the app ran.

The tester confirmed that the blue LED blinked. SWD observation showed VTOR
at `0x08040000`; the app's millisecond counter advanced from `0x565d` to
`0x578c` to `0x58bb` over successive 300 ms intervals, and GPIOC ODR bit 13
changed from low to high and back to low. The tester then held KEY (PA0);
SUF2BOOT returned as `1209:0001` on `/dev/sdb` and mounted successfully as
VFAT at `/media/root/SUF2BOOT`.

## Fully encrypted (`all`) package

The package was built from the same `blink.bin` with encryption set to `all`,
using the local development signing and decryption fixtures. The output
`build/blackpill/blink-encrypted-hardware-test-20261203-2224.suf2` had SHA-256
`1b6f1217b04d3720886db05faf15cab45dbf3338d751c4060ef9d32c0c8acf51`.
The packer reported a 1,660-byte image in one region. It was installed using:

```sh
sudo -A tools/firmware/flash.sh blackpill --app-only \
  build/blackpill/blink-encrypted-hardware-test-20261203-2224.suf2
```

After installation, SUF2BOOT disappeared and the tester confirmed the blue
LED blinked. SWD showed VTOR at `0x08040000`; the app's millisecond counter
advanced from `0x1744` to `0x1873` to `0x19a3` over successive 300 ms
intervals, and GPIOC ODR bit 13 changed from high to low. The tester held KEY
(PA0); SUF2BOOT returned as `1209:0001` on `/dev/sdb` and mounted successfully
as VFAT at `/media/root/SUF2BOOT`. `STATUS.TXT` reported the installed package
ID as `fef018bfd097e4d2ee20630c06146d9b`.

## Results

| Target | Package | LED blinks | SUF2BOOT disappears in app | KEY returns mountable SUF2BOOT | Result |
| --- | --- | --- | --- | --- | --- |
| Black Pill V2 / STM32F411CEU6 | Signed-only | Confirmed by tester and SWD | Confirmed | Confirmed by tester; mount verified | Pass |
| Black Pill V2 / STM32F411CEU6 | Encrypted (`all`) | Confirmed by tester and SWD | Confirmed | Confirmed by tester; mount verified | Pass |

## Diagnostic and scope

The first signed-only installation used package SHA-256
`d2dcdff4e8c5d9d8940a847f6a2785c77e2b7556e0a5ee103b5b59af903ac9ee`.
Although the drive disappeared and execution entered the app slot, the
application vector table remained at `0x08000000`; its SysTick counter did
not advance, so LED activity and KEY timing did not work. The app startup
build was corrected to set VTOR to `0x08040000`, then the package above was
rebuilt and retested. The first attempt is not counted as a pass.

This report records manual signed-only and fully encrypted update-path tests
on one board using a local development loader. Encrypted-package results apply
only to this test configuration; they do not establish encrypted behavior for
released loaders or other boards. The tests do not establish interrupted-flash
recovery, security assurance, product qualification, or results for other
board revisions or STM32 targets. See the
[STM32 hardware test plan](../stm32-hardware-test-plan.md).

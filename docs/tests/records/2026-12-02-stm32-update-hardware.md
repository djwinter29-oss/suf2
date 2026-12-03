# NUCLEO-H753ZI hardware test report — 2026-12-02

## Test setup

- Board: NUCLEO-H753ZI (STM32H753). Board revision was not recorded.
- Connections: test reported as performed according to the
  [STM32 hardware test plan](../stm32-hardware-test-plan.md), using ST-LINK
  and the user USB connection. Exact serial path and USB IDs were not
  recorded.
- Loader: tester confirmed a local development loader with the matching test
  master key was used. Whether it was provisioned during this test was not
  recorded.
- Target configuration: `stm32h753`; family `0x6db66082`; application base
  `0x08040000`, as specified by the plan. Exact product, key IDs, build
  command, host/tool versions and package hashes were not recorded.
- Keys: test fixtures only; no key contents are included in this report.

## Results

The tester reported that both package cases completed as expected. For each
case, LD2 blinked in the application, SUF2BOOT disappeared while the
application ran, and holding B1 returned to a mountable SUF2BOOT drive.

| Target | Package | LD2 blinks | SUF2BOOT disappears in app | B1 returns to mountable SUF2BOOT | Result |
| --- | --- | --- | --- | --- | --- |
| NUCLEO-H753ZI / STM32H753 | Signed-only | Confirmed by tester | Confirmed by tester | Confirmed by tester | Pass |
| NUCLEO-H753ZI / STM32H753 | Encrypted (`all`) | Confirmed by tester | Confirmed by tester | Confirmed by tester | Pass |

The encrypted case used the matching local development loader; released demo
loaders do not contain a decryption key. Raw USB/console output, package
hashes, host/tool versions and board revision were not captured. This report
records one NUCLEO-H753ZI run only; it does not establish results for the
Black Pill or other STM32 boards.

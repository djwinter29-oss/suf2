# RP2 Pico and Pico 2 hardware test report — 2026-12-03

## Test setup

- Boards: Raspberry Pi Pico (RP2040) and Pico 2 (RP2350). Board revisions
  were not captured.
- USB: one data-capable cable per board. The Pico was tracked on host USB
  port 1-1.3; the Pico 2 on port 1-1.2. An ESP32-S3 SUF2BOOT device on
  port 1-1.1 remained connected and was not used for either test.
- Loaders: locally built and provisioned separately for each target, then
  reprovisioned with the idle LED change. Matching development signing and
  decryption keys were used.
- Build configuration:

  | Target | Product | Family | Application base | Production | Key IDs |
  | --- | --- | --- | --- | --- | --- |
  | RP2040 | `SUF2LOCAL` | `0xe48bff56` | `0x10011000` | Off | Signing 1; decryption 1 |
  | RP2350 | `SUF2LOCAL` | `0xe48bff59` | `0x10011000` | Off | Signing 1; decryption 1 |

- Keys: published repository development fixtures only. They are not suitable
  for products. No key contents are included in this report.
- Host: Linux `6.18.60+rpt-rpi-v8`; Python 3.13.5, CMake 3.31.6, Ninja
  1.12.1, Arm GNU Toolchain 14.2.1.
- Source revision: `66cfaff` plus the uncommitted RP2 loader LED change.

## Artifacts

| Target | Artifact | SHA-256 |
| --- | --- | --- |
| RP2040 | Loader after idle-LED change | `26284a9bb64dd3a56569717443c6060323821fc5185f1e631098496b8b2b5ac1` |
| RP2040 | Signed-only package | `a3be32b1d675c0ab4bcf1ce1f7a6785296b433f6b8693342e7188cd14e99472a` |
| RP2040 | Fully encrypted package (`--encrypt all`) | `cc2313276caee96ea9488d357e6d12447ccb261a97fc237071d301fb71062ab8` |
| RP2350 | Loader after idle-LED change | `98f31929a50f62e3823cefba24f1c3722c4cda3f100dadbf95a6ac513969f638` |
| RP2350 | Signed-only package | `37a664a1cbe68e6372a4def8775fdda21a13e6d684b54f3d1681fe42732993d3` |
| RP2350 | Fully encrypted package (`--encrypt all`) | `51da466a1bbac476923c589a0428903151e5fe967e8f21a3ea6f9afd414e5efb` |

## Results

| Target | Package | LED blinks in app | SUF2BOOT absent in app | BOOTSEL recovery and mountability | Result |
| --- | --- | --- | --- | --- | --- |
| Pico / RP2040 | Signed-only | Confirmed by tester | Confirmed by host observations | Drive returned and was mounted to install the next case | Pass |
| Pico / RP2040 | Encrypted (`all`) | Confirmed by tester | Confirmed by host observations | Drive returned and mounted; loader info confirmed RP2040 family `0xe48bff56` | Pass |
| Pico 2 / RP2350 | Signed-only | Confirmed by tester | Confirmed by host observations | Drive returned and was mounted to install the next case | Pass |
| Pico 2 / RP2350 | Encrypted (`all`) | Confirmed by tester | Confirmed by host observations | Drive returned and mounted; loader info showed family `0xe48bff59` | Pass |

The RP2040 ROM drive appeared as `RPI-RP2` (`2e8a:0003`); its application
enumerated as `2e8a:000a`, and recovery used `1209:0001`. The RP2350 ROM drive
appeared as `RP2350` (`2e8a:000f`); its application enumerated as `2e8a:0009`,
and recovery used `1209:0001`. For both boards, the SUF2BOOT volume belonging
to the tested board disappeared in application mode and returned in recovery.
The separate ESP32-S3 volume on port 1-1.1 was distinguished by USB path and
left untouched. Console logs were not captured.

Both package cases were exercised on each board. The encrypted packages
remained bootable with their matching test master keys.

## Idle loader LED checks

Both RP2 loaders keep the onboard LED off while SUF2BOOT is idle; receiving
and failure signals remain, and the blink application continues to flash the
LED. After reprovisioning each loader and entering SUF2BOOT with BOOTSEL, the
host confirmed the recovery volume returned and the tester confirmed the
onboard LED was off on both boards.

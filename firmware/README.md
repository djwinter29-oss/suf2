# SUF2 firmware

This folder contains the [C firmware authentication library](suf2/README.md) and board
bootloader demos. The library supplies verification building blocks, not a
complete bootloader. The demos are development examples, not ready-to-ship
products. See [support and validation](../docs/project/support-and-validation.md)
for current support, hardware evidence and limitations.

## Choose a task

| If you want to... | Go directly to |
| --- | --- |
| Use the C firmware authentication library | [APIs and integration](suf2/README.md#apis-and-integration) |
| Run library tests | [Unit, native and consumer checks](suf2/README.md#testing) |
| Configure or replace a crypto backend | [Build configuration](suf2/README.md#build-configuration-and-compatibility) and [provider checks](suf2/README.md#qualifying-a-crypto-provider) |
| Build a demo with your own keys | [Developer build walkthrough](../docs/implementers/building-demos.md) |
| Install or adapt a board demo | [Board guides below](#board-demos) |
| Validate installation and boot | [Manual checklist below](#manual-bootloader-validation) |

The [specification](../docs/spec/suf2-specification.md) owns the format and
receiver requirements; the [design guidelines](../docs/implementers/design-guidelines.md)
and [platform integration guide](../docs/implementers/platform-integration.md)
cover receiver and platform responsibilities.

## Getting the libraries

Demo builds fetch their pinned dependencies into ignored `firmware/lib/`.
Revisions and the prefetch entry point live in
[suf2_dependencies.cmake](boards/cmake/suf2_dependencies.cmake).

Install CMake, Ninja or Make, and Python 3.10+ with `cryptography`.
RP2 and STM32 builds also need `arm-none-eabi-gcc`; ESP32-S3 needs the
[ESP-IDF setup](boards/esp32s3/README.md#1-build-the-two-images).
For host-only tests, see the [library test prerequisites](suf2/README.md#testing)
rather than installing a board SDK.

## The library

Library APIs, build options, resource guidance, provider qualification and
test commands are documented together in the
[portable C library guide](suf2/README.md).

## Board demos

Each board keeps its CMake entry point and guides at its top level, loader
sources and ports under `suf2-boot/src/`, and example application under `blink/`.
Use the board guide directly for build, installation, flash layout and recovery:

| Target | Guide |
| --- | --- |
| RP2040 and RP2350 | [RP2](boards/rp2/README.md) |
| STM32H753 / NUCLEO-H753ZI | [STM32H7](boards/stm32h7/README.md) |
| STM32F411 / WeAct Black Pill | [Black Pill](boards/blackpill/README.md) |
| ESP32-S3 | [ESP32-S3](boards/esp32s3/README.md) |

`tools/firmware/build.sh --help` lists the build targets. For a step-by-step
local build with custom keys, follow the
[developer build guide](../docs/implementers/building-demos.md).

## Manual bootloader validation

Test installation and boot behavior only on explicitly authorized development
hardware with a known trusted recovery method. No host simulation substitutes
for these checks. Existing evidence and its gaps are listed under
[Hardware evidence](../docs/project/support-and-validation.md#hardware-evidence).
Record the board/chip, SDK/compiler, build configuration, provisioning
assumptions and observed results against the
[platform conformance cases](../docs/spec/conformance.md#6-platform-integration-and-assurance).

- Install an authorized signed package, cold-boot it, and confirm the actual
  application runs only after installed-region verification.
- Check rejection of wrong keys, policy, signatures, tags, incomplete coverage
  and invalid destinations without granting boot eligibility.
- Exercise real USB partial writes, reordering and retransmission; inspect
  excluded flash bytes and short-region sector tails.
- Interrupt collection, programming, journal and commit writes, then test the
  documented recovery/old-image eligibility behavior.
- Corrupt installed image bytes and confirm cold boot refuses them.
- Measure task/interrupt stack high-water marks, provider allocation peaks and
  the configured reception limits.

Use the board-specific [RP2](../docs/tests/rp2-hardware-test-plan.md),
[STM32](../docs/tests/stm32-hardware-test-plan.md) or
[ESP32-S3](../docs/tests/esp32s3-hardware-test-plan.md) procedure for execution,
and keep results in [dated records](../docs/tests/records/).

Do not use these tests to provision irreversible OTP/eFuse settings. Hardware
secure boot and protected keys/policy remain separate integration requirements.

## Security limits

- Authentication is mandatory; transit decryption requires provisioned master
  keys. Installed firmware remains plaintext; the demos do not claim encrypted
  conformance.
- The demos do not provision hardware secure boot or protected recovery/debug
  paths. RP2040 lacks hardware secure boot; RP2350 and ESP32-S3 security
  provisioning is not automated here.
- Anti-rollback and encryption at rest are outside the design scope.
- Development keys and default USB IDs are for testing, not products.

Read the [platform requirements](../docs/implementers/platform-integration.md)
and the matching board guide before relying on a loader.

## License

BSD-3-Clause. pico-sdk and TinyUSB are BSD/MIT licensed; Mbed TLS is
Apache-2.0 or GPL-2.0-or-later. ESP-IDF is Apache-2.0 and includes components
with their own licenses, including BSD-2-Clause micro-ecc.

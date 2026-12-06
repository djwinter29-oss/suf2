# SUF2 platform integration

This page describes the boundary between the SUF2 receiver contract and the
current board integrations. It is not a product qualification or a complete
security assessment.

The [specification](../spec/suf2-specification.md) owns package and receiver
requirements; the [design guidelines](design-guidelines.md) cover reusable
receiver architecture and implementation choices. The [security
design](../security/security-design.md) explains which responsibilities SUF2
covers and which belong to the platform. For product decisions about claims,
threats, boot paths, keys, provisioning, recovery, rollback, confidentiality
and acceptance evidence, use the
[platform security considerations](../security/platform-security-considerations.md).
The [support and validation page](../project/support-and-validation.md) owns
current implementation status and project evidence. Individual board guides
own build, storage-layout, provisioning and recovery instructions.
For proposed protection settings, integration gaps and provisioning safety,
see the [board boot-chain recommendations](building-demos.md#7-plan-boot-chain-hardening). Those
advisory guides do not describe protections enabled by the demos.

## Current board integrations

The notes below focus on each demo's role in the boot trust chain. The linked
board guides describe the update flow and its limitations.

### RP2040 and RP2350

Both demos use the RP2 receiver and boot flow. They verify the candidate before
commit and reverify the installed image during boot. The RP2040 has no hardware
secure-boot mechanism, and BOOTSEL, SWD and external-flash access can replace
the loader or its trust material. The RP2350 has ROM secure-boot capabilities,
but the demo does not enable them or provision OTP. Thus, SUF2 package checks
do not establish a hardware-protected boot chain on either demo.

See the [RP2 board guide](../../firmware/boards/rp2/README.md) for the install
and recovery flows. The [RP2040](secure-boot/rp2040.md) and
[RP2350](secure-boot/rp2350.md) boot-chain guides describe the proposed
hardening: on the RP2040 the root of trust stays replaceable, and on the RP2350
the guide uses OTP and ROM secure boot without TrustZone. Product decisions
about protecting the loader, closing alternate boot paths and irreversible
provisioning belong in the [platform security
considerations](../security/platform-security-considerations.md).

### STM32H753 and Black Pill

Both demos reuse the RP2 receiver but have board-specific boot flows. They
verify candidates before commit and reverify installed images during boot.
Their platform protections differ:

- **STM32H753:** The demo does not configure readout protection (RDP), write
  protection, secure access mode or other option bytes; the ST-LINK debug port
  remains open.
- **Black Pill:** The demo does not configure option bytes, readout protection
  or irreversible security settings; BOOT0 ROM recovery and SWD/debug remain
  available.

Neither demo has a hardware secure-boot chain that authenticates the loader.
SUF2 package checks therefore do not protect a replaceable loader or its trust
material.

See the [STM32H7 guide](../../firmware/boards/stm32h7/README.md) and [Black Pill
guide](../../firmware/boards/blackpill/README.md) for board limitations and
recovery. The [STM32H753](secure-boot/stm32h753.md) and
[STM32F411](secure-boot/stm32f411.md) boot-chain guides propose RDP Level 1 plus
write protection. That isn't an immutable root, and replacing the loader or key
means erasing and reprogramming each device, so it suits a single board rather
than a fleet. Qualification must use the exact part, board revision and shipped
configuration.

### ESP32-S3

The experimental ESP32-S3 integration uses a custom second-stage bootloader
and a separate USB recovery application. The bootloader authorizes the
committed application after SUF2 verification and native-image validation.
This profile authenticates the complete ESP-IDF application BIN; it is not a
claim of flat-image conformance.

The demo does not enable hardware secure boot or flash encryption, burn eFuses
or disable ROM download/debug access. Package authentication therefore does
not protect a replaceable loader or close those other paths. Cross-builds and
host package checks do not validate ROM crypto, physical flash behavior or
reset and power-loss handling.

See the [ESP32-S3 guide](../../firmware/boards/esp32s3/README.md) for the
experimental profile, boot flow and recovery limitations, and the
[ESP32-S3 boot-chain guide](secure-boot/esp32s3.md) for the proposed hardening. Use the
[ESP32-S3 hardware test plan](../tests/esp32s3-hardware-test-plan.md) for
board-level validation.

## Evidence

The repository's test plans describe manual procedures; the
[support and validation page](../project/support-and-validation.md) summarizes
the evidence currently available and its limits. Product-specific claims and
qualification records belong to the product team; use the
[platform security
considerations](../security/platform-security-considerations.md#11-production-acceptance-and-evidence)
for the decision record and evidence guidance. Distinguish host or build checks
from tests performed on target hardware.

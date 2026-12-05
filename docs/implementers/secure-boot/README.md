# Board boot-chain hardening recommendations

These advisory guides describe how to plan a protected boot chain for the five
example targets. They are not provisioning recipes or evidence that the demos
implement these protections. No hardware security settings are changed by
following the reading path.

SUF2 package authentication and platform secure boot are separate. The
[specification](../../spec/suf2-specification.md) owns SUF2 requirements;
the [trust chain](../../reference/trust-chain.md) explains the general
verified-boot claim. The [platform integration notes](../platform-integration.md)
own current demo behavior, and [support and validation](../../project/support-and-validation.md)
owns implementation evidence.

## Choose a target

| Target | Recommended direction | Current demo boundary |
| --- | --- | --- |
| [RP2040 / Pico](rp2040.md) | State a limited authenticated-update claim, or select hardware with a protected boot root. | No hardware secure boot; loader replacement remains possible. |
| [RP2350 / Pico 2](rp2350.md) | Evaluate ROM-enforced signed boot and a protected SUF2 verification stage. | ROM secure boot and OTP provisioning are not enabled by the demo. |
| [STM32H753 / NUCLEO-H753ZI](stm32h753.md) | Evaluate protected internal-flash boot code, boot-path restrictions and secure access mode. | No option-byte protections; debug remains open. |
| [STM32F411 / Black Pill](stm32f411.md) | Evaluate loader write protection and part-specific debug/boot restrictions. | No option-byte protections; SWD and BOOT0 recovery remain available. |
| [ESP32-S3](esp32s3.md) | Integrate Secure Boot V2 across the custom second stage, recovery and application. | Hardware secure boot and flash encryption are not enabled. |

The STM32 controls are not equivalent to ROM verification of a signed loader.
Readout protection, write protection, authentication and confidentiality serve
different purposes. A table entry is a design direction, not a complete
configuration or a recommendation to lock an evaluation board.

## Reading and integration path

1. Use [platform security considerations](../../security/platform-security-considerations.md)
   to define the attacker capabilities, security claim and recovery promise.
2. Read the target guide and its vendor references for the exact silicon.
3. Build with product-specific trust material using the
   [developer build guide](../building-demos.md). Public test keys are never
   suitable for a product; private signing keys stay off the device.
4. Resolve the target's integration gaps before writing a provisioning
   procedure. Review every normal, debug, ROM, recovery and service boot path.
5. Validate the final configuration on explicitly authorized hardware and
   record what was observed, not merely the intended behavior.

The recommendations apply to both C and Rust integrations, but their binaries,
link layouts, startup code and evidence are not interchangeable. Use the
[C board guides](../../../firmware/boards/) and
[Rust board guide](../../../firmware-rs/boards/README.md) for actual build
behavior. Qualify each shipped implementation independently.

## Provisioning safety gate

Before any hardware write, record the exact part and silicon revision, board
and flash configuration, source revision, SDK/tool versions, image hashes,
public-key fingerprints and existing security settings. Use a read-only
inspection procedure verified for those tool versions.

Do not record private keys, AES secrets or generated secret headers in this
repository. Protect key-bearing backups and binaries outside published records.

A product-specific provisioning procedure needs an approved order of operations,
expected settings, readback checks, stop conditions and a service/recovery
decision. Distinguish reversible flash writes from irreversible security
changes. The authorization must identify the target and operation; a request
to build a demo is not permission to flash or lock it.

OTP, eFuse, option-byte and RDP changes are not automated by these guides.
In particular, some security-enabled firmware can provision settings on first
boot: flashing and resetting that firmware is itself a provisioning operation.
Do not use an ordinary demo flash command as a secure-provisioning procedure.

`SUF2_PRODUCTION` is a build guard, not proof of hardware protection. Secure
boot also does not automatically provide rollback resistance, stored-firmware
confidentiality or resistance to invasive and fault-injection attacks.

## Validation and evidence

These are intended acceptance checks, not executed results:

- Boot the authorized loader and application after a cold reset.
- Reject modified or wrong-key boot stages and application packages before
  execution. Confirm the failure response and authorized recovery behavior.
- Exercise every attacker-reachable debug, ROM download, alternate-boot and
  service path under the final policy. An unauthorized loader must not run.
- Confirm application updates cannot replace the verifier, its keys or policy.
  Include attempts from compromised application code if that attacker is in scope.
- Exercise interruption during installation and commit, then prove recovery
  remains trusted and reachable with the final security settings.
- Test loader failure and key-loss scenarios against the stated service policy.
  Do not promise recovery through a path that locking has removed.

Target guides add platform-specific checks. Put executable manual procedures in
the matching [RP2](../../tests/rp2-hardware-test-plan.md),
[STM32](../../tests/stm32-hardware-test-plan.md) or
[ESP32-S3](../../tests/esp32s3-hardware-test-plan.md) test plan when an
implementation is ready. Existing demo plans do not establish protected-boot
qualification.

Store dated execution evidence in [test records](../../tests/records/) using
`YYYY-MM-DD-<purpose>[-<context>].md`. Record exact configuration, observations,
failures and unrun checks; never present a build, dry run or portable-library
test as hardware validation.

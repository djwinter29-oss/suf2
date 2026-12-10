# SUF2 documentation

This index maps the documentation by audience and topic. The root
[README](../README.md) is the project overview and quick-start; this page
points to the authoritative documents for deeper design, implementation and
release details.

## Choose a reading path

| If you want to… | Read |
| --- | --- |
| Understand the purpose and trade-offs | [Why SUF2?](project/rationale.md) |
| Walk through a physical board test with Copilot | [Manual hardware test skill](../.github/skills/manual-hardware-test/SKILL.md) and the matching board test plan below |
| Package firmware from the command line | [Pack your first image](../host/command-line-guide.md#pack-your-first-image); installation: [Python](../host/python/README.md) or [.NET](../host/dotnet/README.md#use-the-standalone-application) |
| Build a firmware demo with your own keys | [Developer build walkthrough](implementers/building-demos.md) |
| Install or adapt a board demo | [RP2](../firmware/boards/rp2/README.md), [STM32H7](../firmware/boards/stm32h7/README.md), [Black Pill](../firmware/boards/blackpill/README.md) or [ESP32-S3](../firmware/boards/esp32s3/README.md) |
| Use the C firmware authentication library | [APIs and integration](../firmware/suf2/README.md#apis-and-integration) and [build configuration](../firmware/suf2/README.md#build-configuration-and-compatibility) |
| Try the Rust firmware authentication library and board demos | [Rust authentication library guide](../firmware-rs/README.md) |
| Run library tests | [Test commands and scope](../firmware/suf2/README.md#testing): mocked unit tests, real-crypto native checks and independent consumers |
| Qualify a crypto backend or measure resources | [Provider checks](../firmware/suf2/README.md#qualifying-a-crypto-provider) and [resource guidance](../firmware/suf2/README.md#resource-evidence-and-remaining-platform-gates) |
| Validate ESP32-S3 USB update and recovery on hardware | [ESP32-S3 hardware test plan](tests/esp32s3-hardware-test-plan.md) and [dated test records](tests/records/) |
| Test Pico/Pico 2 update and recovery on hardware | [RP2 hardware test plan](tests/rp2-hardware-test-plan.md) and [dated test records](tests/records/) |
| Test Black Pill/NUCLEO update and recovery on hardware | [STM32 hardware test plan](tests/stm32-hardware-test-plan.md) and [dated test records](tests/records/) |
| Design a receiver | [Threat model](reference/threat-model.md), [trust chain](reference/trust-chain.md), [specification](spec/suf2-specification.md), then the [receiver design guidelines](implementers/design-guidelines.md) |
| Understand current board integration behavior and limits | [Platform integration notes](implementers/platform-integration.md) |
| Plan boot-chain hardening for an example board | [Target guide selection](implementers/building-demos.md#7-plan-boot-chain-hardening), then [RP2040](implementers/secure-boot/rp2040.md), [RP2350](implementers/secure-boot/rp2350.md), [STM32H753](implementers/secure-boot/stm32h753.md), [STM32F411](implementers/secure-boot/stm32f411.md) or [ESP32-S3](implementers/secure-boot/esp32s3.md) |
| Plan product security decisions and evidence | [Platform security considerations](security/platform-security-considerations.md) |
| Check intended conformance cases | [Conformance catalogue](spec/conformance.md) and [support and validation](project/support-and-validation.md) |
| Run shared host functional checks | [Host functional test plan](tests/host-functional-test-plan.md) and [dated test records](tests/records/) |
| Understand current support and evidence | [Support and validation](project/support-and-validation.md) |
| Prepare a tagged release | [Release guide](deployment/releasing.md) |
| Use the Rust firmware authentication library from crates.io | [`suf2` crate guide](../firmware-rs/suf2/README.md) and [API documentation](https://docs.rs/suf2) |
| Publish the Rust crate | [Rust crate publishing](deployment/releasing.md#rust-crate-publishing) |
| Publish the Core library to NuGet | [Core NuGet publishing](deployment/publishing-core-nuget.md) |
| Review signed demo firmware releases | [Signed demo firmware](deployment/signed-demo-firmware.md) |

## Document ownership

Use the document in this table as the source of truth for each topic. Other
guides should link to it rather than copy detailed requirements.

| Topic | Authoritative document |
| --- | --- |
| Motivation and design trade-offs | [Why SUF2?](project/rationale.md) |
| General firmware-update threats and secure-boot trust chain | [Threat model](reference/threat-model.md), [trust chain](reference/trust-chain.md) and [secure-boot lifecycle](reference/secure-boot-lifecycle.md) |
| Exact package format, cryptography and receiver requirements | [Specification](spec/suf2-specification.md) |
| Test fixtures, cases and expected results | [Conformance catalogue](spec/conformance.md) |
| Host functional execution procedure and dated run records | [Host functional test plan](tests/host-functional-test-plan.md) and [test records](tests/records/) |
| ESP32-S3 USB update/recovery hardware procedure and dated results | [ESP32-S3 hardware test plan](tests/esp32s3-hardware-test-plan.md) and [test records](tests/records/) |
| RP2 button-update hardware procedure and dated results | [Pico/Pico 2 hardware test plan](tests/rp2-hardware-test-plan.md) and [test records](tests/records/) |
| STM32 button-update hardware procedure and dated results | [STM32 hardware test plan](tests/stm32-hardware-test-plan.md) and [test records](tests/records/) |
| SUF2-specific security rationale and limits | [Security design](security/security-design.md) |
| Product security decisions and evidence for a SUF2 platform | [Platform security considerations](security/platform-security-considerations.md) |
| Reusable receiver implementation choices | [Design guidelines](implementers/design-guidelines.md) |
| Current board integration behavior and limits | [Platform integration](implementers/platform-integration.md) |
| Advisory boot-chain hardening for the five example targets | [Target guide selection](implementers/building-demos.md#7-plan-boot-chain-hardening) and its target guides; shared provisioning safety and qualification criteria belong to [platform security considerations](security/platform-security-considerations.md) |
| C firmware authentication library integration, build configuration and automated checks | [Library guide](../firmware/suf2/README.md); individual API contracts remain in the [headers](../firmware/suf2/include/) |
| Rust firmware authentication library, its C mapping and its checks | [Rust authentication library guide](../firmware-rs/README.md) |
| Rust crate usage and platform-port responsibilities | [`suf2` crate guide](../firmware-rs/suf2/README.md) |
| Local demo builds with custom keys and optional encryption | [Developer build guide](implementers/building-demos.md) |
| Shared Python/.NET CLI commands and packaging behavior | [CLI user guide](../host/command-line-guide.md) |
| Implementation support, validation evidence and known limits | [Support and validation](project/support-and-validation.md) |
| Tagged release gates, host packages and repository publishing setup | [Release guide](deployment/releasing.md) |
| Core NuGet publishing | [Core NuGet publishing guide](deployment/publishing-core-nuget.md) |
| Signed demo firmware packaging and limitations | [Signed demo firmware guide](deployment/signed-demo-firmware.md) |

The threat model, trust chain and lifecycle are reusable, platform-independent
references. The specification defines SUF2 requirements; the security design
explains their rationale and limits. Neither is evidence that an
implementation meets those requirements. The conformance catalogue describes
intended cases, not proof that they pass.

When behavior or design guidance changes, update the document that owns it.
Keep reusable material separate from SUF2 requirements and integration
guidance. Link to authoritative details rather than copying them into rationale,
status or board guides.

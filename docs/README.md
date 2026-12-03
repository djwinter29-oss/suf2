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
| Package firmware from the command line | [CLI user guide](../host/command-line-guide.md), then the [Python](../host/python/README.md) or [.NET](../host/dotnet/README.md) setup guide |
| Build and try a firmware demo | [Developer build guide](implementers/building-demos.md), then the matching board guide in [firmware/boards](../firmware/boards/) |
| Validate ESP32-S3 USB update and recovery on hardware | [ESP32-S3 hardware test plan](tests/esp32s3-hardware-test-plan.md) and [dated test records](tests/records/) |
| Test Pico/Pico 2 update and recovery on hardware | [RP2 hardware test plan](tests/rp2-hardware-test-plan.md) and [dated test records](tests/records/) |
| Test Black Pill/NUCLEO update and recovery on hardware | [STM32 hardware test plan](tests/stm32-hardware-test-plan.md) and [dated test records](tests/records/) |
| Design or integrate a receiver | [Threat model](reference/threat-model.md), [trust chain](reference/trust-chain.md), [specification](spec/suf2-specification.md), then the [design guidelines](implementers/design-guidelines.md) and [platform integration notes](implementers/platform-integration.md) |
| Check intended conformance cases | [Conformance catalogue](spec/conformance.md) and [implementation status](project/implementation-status.md) |
| Run shared host functional checks | [Host functional test plan](tests/host-functional-test-plan.md) and [dated test records](tests/records/) |
| Understand current support and evidence | [Implementation status](project/implementation-status.md) |
| Prepare or publish a release | [Release guide](deployment/releasing.md) |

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
| Receiver design and board integration | [Design guidelines](implementers/design-guidelines.md) and [platform integration](implementers/platform-integration.md) |
| Local demo builds with custom keys and optional encryption | [Developer build guide](implementers/building-demos.md) |
| Shared Python/.NET CLI commands and packaging behavior | [CLI user guide](../host/command-line-guide.md) |
| Implementation compatibility, evidence and release availability | [Implementation status](project/implementation-status.md) |
| Release gates, packaging and publishing setup | [Release guide](deployment/releasing.md) |

The threat model, trust chain and lifecycle are reusable, platform-independent
references. The specification defines SUF2 requirements; the security design
explains their rationale and limits. Neither is evidence that an
implementation meets those requirements. The conformance catalogue describes
intended cases, not proof that they pass.

When behavior or design guidance changes, update the document that owns it.
Keep reusable material separate from SUF2 requirements and integration
guidance. Link to authoritative details rather than copying them into rationale,
status or board guides.

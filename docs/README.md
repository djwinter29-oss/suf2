# SUF2 documentation

For runnable host prototypes, see [host tools](../host/README.md): Python and
.NET CLI packers, an Avalonia desktop app that embeds the browser dashboard,
and shared key-format examples. The [CLI user guide](../host/cli.md) covers the
common Python/.NET interface. The
device side, a portable C block-processing and manifest-authentication library
with RP2040/RP2350 and experimental ESP32-S3 demo bootloaders, is in
[firmware](../firmware/README.md).

The specification defines a package format and mandatory verification checks,
not a secure bootloader architecture. Integrators may buffer complete packages,
stage encrypted blocks or process chunks incrementally. The bootloader and
platform must enforce authentication, safe commit and per-boot verification.

The current contract is a draft, not implemented conformance. For the exact
proposal and its differences from runnable prototypes, read the
[specification](spec/suf2-specification.md) and its
[prototype support status](status.md).
Existing tests do not establish full draft conformance or platform assurance.

## Documentation ownership

Each topic has one owner. Other documents link to it rather than maintaining
another copy of its details.

| Topic | Owner |
| --- | --- |
| Exact wire fields, offsets, sizes, flags, identifiers, cryptographic construction, receiver requirements and wire-derived resource examples | [Specification](spec/suf2-specification.md) |
| Test fixtures, cases, expected results and vector plans | [Conformance catalogue](spec/conformance.md) |
| Threat analysis, security rationale and protection limits | [Security design](security/security-design.md) |
| Motivation and design trade-offs | [Why SUF2?](why-suf2.md) |
| Receiver design choices and board integration guidance | [Design guidelines](implementers/design-guidelines.md) and [platform integration](implementers/platform-integration.md) |
| Shared Python/.NET CLI commands, options and packaging behavior | [CLI user guide](../host/cli.md) |
| Runtime setup, browser/firmware usage and implementation-specific checks | [Host tools](../host/README.md), [Python](../host/python/README.md), [.NET](../host/dotnet/README.md), [dashboard](../host/direct/README.md) and [firmware](../firmware/README.md) |
| Draft-to-prototype compatibility summary | [Implementation status](status.md) |

For a wire-format change, update the specification and any affected conformance
cases. Do not copy the new field, flag or size into every README or guide.
Update another document only when its own explanation, usage, implementation
status or integration advice changes. Existing implementation examples and
historical values may remain when clearly labeled; they are not definitions
of the current draft. Do not generate duplicate format summaries.

## Reusable security references

These documents describe general security considerations. They are intended as stable references, independent of the SUF2 format.

| Document | Purpose |
| --- | --- |
| [reference/threat-model.md](reference/threat-model.md) | Stable, generic threat model for firmware update and secure boot: scope, trust boundaries, assets, attackers, objectives and threats |
| [reference/trust-chain.md](reference/trust-chain.md) | Stable, generic secure-boot trust chain, requirements and assurance labels |
| [reference/secure-boot-lifecycle.md](reference/secure-boot-lifecycle.md) | Stable, generic firmware update and boot decisions, from candidate reception through application handoff |

## SUF2 project documentation

| Folder | Document | Purpose |
| --- | --- | --- |
| docs | [why-suf2.md](why-suf2.md) | Why SUF2 uses UF2-derived transport, what it adds, and the design trade-offs |
| [spec/](spec/) | [suf2-specification.md](spec/suf2-specification.md) | SUF2 v0.1 UF2-derived format, package and manifest layout, cryptographic construction and receiver rules |
| [spec/](spec/) | [conformance.md](spec/conformance.md) | Draft portable conformance cases, planned producer checks and platform assurance tests; vectors are future work |
| [security/](security/) | [security-design.md](security/security-design.md) | What SUF2 v0.1 does about each threat, what it leaves to the platform, and what it accepts |
| [implementers/](implementers/) | [design-guidelines.md](implementers/design-guidelines.md) | How to build a receiver and loader safely |
| [implementers/](implementers/) | [platform-integration.md](implementers/platform-integration.md) | Preliminary SUF2 integration notes for RP2040, RP2350, ESP32-S3 and future platforms |
| [deployment/](deployment/) | [releasing.md](deployment/releasing.md) | What CI checks, how to cut a release, and the repository setup publishing needs |

Suggested reading order: start with [Why SUF2?](why-suf2.md) for the motivation, then read the reusable threat model and trust chain. Continue with the specification and the security design, then the design guidelines and the conformance catalogue. Consult the platform integration notes when assessing a specific board.

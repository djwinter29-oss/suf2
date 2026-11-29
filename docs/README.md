# SUF2 documentation

For runnable host prototypes, see [host tools](../host/README.md): Python and
.NET CLI packers, a browser dashboard, and shared key-format examples. The
device side, a C verifier library with RP2040/RP2350 and experimental ESP32-S3 integrations, is in
[firmware](../firmware/README.md).

The specification defines a package format and mandatory verification checks,
not a secure bootloader architecture. Integrators may buffer complete packages,
stage encrypted blocks or process chunks incrementally. The bootloader and
platform must enforce authentication, safe commit and per-boot verification.

The current contract is a draft. It uses a custom `SUF2` first magic in a
UF2-derived block layout and permits one-to-four-region images with variable
1-to-432-byte chunks (256 recommended), target MCU family IDs, unsigned
32-bit signing/master-key IDs and a 44-byte header with a package salt, image flags 8/9 and manifest flags 10/11,
HKDF-SHA-256 package keys and implicit block-number nonces,
a fixed-width 12-byte ASCII product name, informational creation metadata,
signed familyID/security_version and a 160-to-280-byte region manifest for boot verification.
Manifest zero and images 1 ... N must agree with typed flags. A protected R_max
bounds variable counts in fixed capacity; encrypted key IDs are nonzero and
K_pkg is derived once per processed encrypted session. Rollback enforcement
remains outside the profile. No current
packer or receiver implements this revision. The dashboard experimentally uses
an earlier contiguous per-block transport (flags 2/3 and optional encrypted
manifests), without its older direct-key construction's shared AES-key lifetime
accounting or the new derivation. CLI producers and
portable firmware still use contiguous flags 0/1 and plaintext manifests.
Dashboard **None** preserves that older compatibility. Existing tests do not
establish region-table conformance or platform assurance.
See [specification section 13](spec/suf2-specification.md#13-open-items).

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

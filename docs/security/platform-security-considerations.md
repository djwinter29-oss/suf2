# Platform security considerations

**Initial draft.** These considerations are for products using SUF2, not a
description of protections enabled by the demos. They discuss choices and
trade-offs; they do not add requirements to the SUF2 profile or recommend a
particular chip.

The [security design](security-design.md) explains SUF2's security scope and
responsibilities. The [platform integration notes](../implementers/platform-integration.md)
describe the current demo platforms. Use the
[support and validation page](../project/support-and-validation.md) for
implemented behavior and evidence, not the options discussed here.

## Start with the protection needed

Consider who can access the product: a remote sender of update files, an
application with a software vulnerability, a technician with debug access, or
someone who can replace external flash or probe a board. These are different
attacker capabilities and can lead to different hardware choices.

For SUF2, ask two separate questions:

- Can the device reject firmware that its signing policy did not authorize?
- Can someone bypass that decision by replacing the loader, changing its
  keys or policy, or using another boot path?

A secure element may help protect a secret without solving the second
problem. Likewise, hardware secure boot may protect the verifier without
keeping distributed or installed application firmware confidential. See the
[trust-chain requirements](../reference/trust-chain.md#2-requirements-for-a-verified-boot-claim)
before making a verified-boot claim.

## Key management and secure hardware

### Separate the key roles

| Material | Where it is needed | Protection to consider |
| --- | --- | --- |
| Firmware signing private key | Host signing environment, not the receiving device | Prevent extraction and unauthorized signing; consider offline signing or an HSM-backed signing service |
| Verification public key and its authorized ID mapping | Device verifier | Prevent replacement or unauthorized policy changes; secrecy is not needed |
| Optional encryption master key | Authorized package producer and receiving devices | Protect confidentiality and restrict derivation access; consider the impact of sharing one key across a fleet |
| Derived package key | Active encrypted-package processing | Limit exposure and lifetime; account for plaintext key material in RAM under the current C interfaces |

Device identity, attestation and platform storage-encryption keys serve other
purposes. Avoid treating them as SUF2 signing or encryption keys. Follow the
existing [key policy](../implementers/design-guidelines.md#6-keys) and
[cryptographic construction](../spec/suf2-specification.md#7-cryptographic-construction)
rather than defining another derivation or key-ID scheme.

### Choose storage for the threat model

| Option | Potential benefit | Questions to resolve |
| --- | --- | --- |
| MCU flash with access protections | Simple integration without another component | Which code and debug/recovery paths can read secrets or replace keys and policy? Do protections cover the attacker in scope? |
| OTP/eFuse or isolated MCU key storage | Can anchor trust or restrict access to long-lived secrets, depending on the device | Is the storage secret or only write-protected? Which operations can use it? What happens after a provisioning mistake or hardware replacement? |
| Isolated execution environment | Can keep key operations outside ordinary application access | What protects the isolated code and its callers? Can a compromised application invoke operations it should not be allowed to use? |
| External secure element | Can keep supported long-lived keys off the MCU and restrict their use | Does it support the exact operations needed? How are its configuration, device binding and communication protected? |

For signed-only SUF2 reception, the device holds a public verification key,
not the firmware signing private key. A separate chip is therefore not needed
just to hide that public key. Protecting the verifier and the integrity of its
trust anchor may be the more important investment.

An external secure element is more directly relevant when protecting an
encryption master key. Check whether an attacker can replace the component,
alter bus responses or request derivations through compromised MCU software.
Non-exportable storage does not by itself prevent unauthorized use, plaintext
exposure elsewhere in the device, or bypass of the boot decision.

### Check compatibility before choosing a component

The portable library separates
[key lookup and derivation](../../firmware/suf2/include/port/suf2_key_port.h)
from the [crypto provider](../../firmware/suf2/include/port/suf2_crypto_port.h).
Those boundaries allow adapters, but do not make every secure element a
drop-in provider:

- A master key may remain non-exportable if the backend can perform the
  specification's exact derivation with it. A proprietary KDF or a differently
  configured operation is not an interchangeable substitute.
- The current key port returns the derived package key as bytes, and the GCM
  port accepts key bytes. It does not expose a hardware-only key-handle path.
  Protecting the master key is therefore not a claim that package keys never
  enter MCU RAM.
- Verification uses an authorized public key and a prehashed signature input.
  Check point validation, signature representation, error handling and
  cleanup against the existing contract.

Also consider bus latency, early-boot availability, concurrency, provider
context storage and cleanup after a timeout or reset. Follow the existing
session-binding and failure rules: a backend failure is not permission to
retry derivation, substitute a key or bypass authentication.

Use the [provider checks](../../firmware/suf2/README.md#qualifying-a-crypto-provider)
as a starting point, then test the real hardware integration. Hardware-backed
signing also needs a host-tool integration that preserves SUF2's signing
construction; using an HSM is an architectural option here, not a claim of
current packer support.

## Provisioning and lifecycle

Consider the complete path from development to manufacturing, servicing and
retirement:

- **Development versus products:** use separate keys and configurations, and
  check that product devices do not trust the repository's public test keys.
  Avoid exposing secrets through build outputs, logs or diagnostic interfaces.
- **Provisioning:** establish who can install keys and policy, how their
  assignment is checked, and how failed or interrupted provisioning is
  detected. Hardware locking and irreversible settings need a separate,
  deliberate procedure, not an automatic demo-build step.
- **Fleet scope:** a shared master key simplifies distribution but broadens
  the impact of extraction. Per-device keys can narrow that exposure, but
  generally require separately encrypted package variants and corresponding
  manufacturing and host-side key management. SUF2 does not supply that
  lifecycle service.
- **Compromise and replacement:** plan what happens if a signer is compromised,
  a master key leaks or a secure element fails. SUF2 does not define key
  rotation or revocation; multiple provisioned keys or a new key ID alone do
  not retire an old key.

Encryption usage and salt-collision risk need assessment across all producers
sharing a master key. Keep the
[producer sequence](../spec/suf2-specification.md#73-producer-sequence) and
encryption limits unchanged when introducing hardware-backed keys.

## Boot, recovery and availability

Protected key storage is useful only as part of the intended boot chain.
Consider ROM download modes, debug access, recovery software and alternate
boot sources alongside the normal SUF2 path. A recovery route that accepts
unauthorized code can bypass an otherwise protected verifier.

If a secure element or isolated service is unavailable, the integration still
needs a defined failure and recovery behavior. Do not silently fall back to
an unprotected key, skip verification or weaken encryption policy. Keep
recovery authorization separate from a convenient way to enter recovery.

SUF2 boot verification does not need the transit encryption master or package
key. An integration may therefore isolate a failed update-decryption service
from verification of an already installed image. This depends on which
services the verifier actually uses; it is not permission to boot without
signature and installed-image checks.

Transit encryption does not protect installed plaintext. Platform flash
encryption, protected rollback state and runtime isolation are separate
choices, not guarantees gained by adding a secure element.

## Evidence to collect

Before claiming a benefit from the selected hardware, record:

- The attacker capabilities covered, the exact device configuration and what
  remains unprotected.
- Which keys can be exported, which operations callers can request, and where
  derived keys or plaintext appear.
- Behavior under component failure, bus errors, reset and interrupted updates,
  including the trusted recovery path.
- Measured boot/update latency and resource use on the actual device.

Keep results in [dated test records](../tests/records/). A component's advertised
features or a successful provider test does not establish protection of the
whole product.

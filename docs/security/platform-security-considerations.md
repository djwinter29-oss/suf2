# Platform security considerations

Before shipping, product teams benefit from a clear view of what they need to
protect, who might attack it, and what happens when something goes wrong. This
guide helps teams consider the boot path, key handling, manufacturing,
recovery and evidence. It is advisory: it does not add
requirements to the SUF2 profile, select a chip, or describe protections
enabled by the demos. The specification defines profile requirements; the
claims table links to the relevant clauses. Elsewhere, the guide describes
product choices. Here, "must" describes a condition for a stated product claim
or recovery outcome, not a new SUF2 requirement. Named devices are examples to
evaluate, not interchangeable recommendations.

The [security design](security-design.md) explains what SUF2 covers and what
the platform must supply. The [secure boot trust chain](../reference/trust-chain.md)
describes the general verified-boot claim. The
[secure boot lifecycle](../reference/secure-boot-lifecycle.md) covers update
and recovery stages, while the
[platform integration notes](../implementers/platform-integration.md) describe
the current demos. This guide focuses on product-specific decisions.

## How to use this guide

The main product decisions are:

- Which claim the product makes and which attackers are in scope.
- Which trusted components and policies protect every update and
  application-start route.
- What happens to boot eligibility and recovery after an update failure,
  rollback attempt or key retirement.
- What firmware and key exposure the product accepts, and what evidence
  supports each claim.

The guide sections form a decision path:

1. Claims, attacker and boot paths (guide sections 1 and 2).
2. Keys, storage and provisioning (guide sections 3 to 5).
3. Key changes, write protection, recovery and rollback (guide sections 6 to 9).
4. Confidentiality and release evidence (guide sections 10 and 11).

These are product decisions, not a one-size-fits-all recipe. A useful record
captures the choice, why it fits and which risk the team accepts.

For example, a USB-serviced instrument may need to accept only authorized
updates and boot verified images. Its threat assessment might include package
submission over USB and power failure during installation, but exclude
invasive chip attacks; firmware secrecy may not be a requirement. The team
could protect the verifier and its policy, keep the signing private key off
service stations, and decide whether trusted USB recovery is enough or the
previous image needs to survive. If physical probing or fault injection later
enters scope, the claim and its supporting evidence would need review.

At sign-off, record these decisions, their supporting evidence and the owners
of accepted residual risks.

## 1. Security claim and responsibilities

The product team first identifies which claims matter: authenticated updates,
verified boot or firmware confidentiality. They are separate; one does not
automatically provide the others.

| Claim | SUF2 profile | Additional platform controls |
| --- | --- | --- |
| Authenticated updates | [SUF2 specification §7.1](../spec/suf2-specification.md#71-whole-image-authorization) defines whole-image authorization; [§8](../spec/suf2-specification.md#8-receiver-behavior) defines receiver checks. | Product key, target and write policies apply to every update route. |
| Verified boot | [SUF2 specification §9.2](../spec/suf2-specification.md#92-boot-verification) requires the loader to verify the retained manifest and installed image before every application start. | The platform protects the loader and boot paths, and preserves checked bytes through handoff. |
| Rollback protection | `security_version` is signed, but SUF2 does not enforce a floor ([SUF2 specification §6.3](../spec/suf2-specification.md#63-signed-security-version)). | A product requiring rollback protection needs a protected floor and a safe update policy. |
| Recoverability | SUF2 requires an independent trusted recovery path for destructive recovery, but does not promise previous-image survival or specify how recovery is accessed ([SUF2 specification §8.3](../spec/suf2-specification.md#83-storage-and-recovery-choices)). | The product defines its availability promise and a trusted, reachable path to install an authorized image. |
| Firmware confidentiality | The SUF2 specification defines optional block encryption ([§7.2](../spec/suf2-specification.md#72-independent-block-encryption)) and receiver policy ([§9.3](../spec/suf2-specification.md#93-encryption-policy)). | Receiver policy sets accepted modes; the platform addresses exposure during distribution, storage, service and execution. |

Here, "whole-image authorization" means that the signature binds the
manifest and every declared region's address, length and plaintext digest;
excluded gaps are not part of the image
([SUF2 specification §7.1](../spec/suf2-specification.md#71-whole-image-authorization)).
For a physical erase or program unit that spans a gap, the receiver must
preserve the excluded bytes or reject the operation
([§8.3](../spec/suf2-specification.md#83-storage-and-recovery-choices)).

A valid signature authenticates the manifest under the verification key.
Local policy determines whether the image may run on this device. Neither
check establishes that the application will work.

This guide uses a few terms precisely. A **loader** is code that runs before
the application and decides which image may start. A **verifier** checks the
SUF2 manifest and installed image; it may be part of the loader or a separate
trusted component. A **recovery loader** is a trusted pre-application path
that can accept an authorized replacement when no application can start. An
image is **eligible** when protected state permits it to be selected for boot.
A **commit** is the durable state change that records a verified candidate as
installed and eligible.

For destructive recovery, the SUF2 specification requires an independent
trusted recovery path but does not prescribe separate hardware or an access
mechanism ([§8.3](../spec/suf2-specification.md#83-storage-and-recovery-choices)).
Here, "independent" means independent of the application being replaced; it
does not imply a separate root of trust, storage, power source or access path.
Product designs should identify shared dependencies, including keys and
services, and consider how their failure affects recovery.

A useful threat statement names capabilities, not just attacker labels.
Someone submitting a malicious package, someone running compromised
application code, and someone with physical debug access pose different
threats. The statement can identify whether attackers can submit or replay
packages, access debug or flash, influence signing or provisioning, or use
laboratory probing and fault injection. The
[threat model](../reference/threat-model.md) is a starting point. Product
teams can also record who owns signing, device policy, manufacturing, recovery
and evidence.

When physical probing, side-channel analysis or fault injection is in scope,
the selected part and configuration need a hardware-specific review. A debug
lock or flash encryption alone does not demonstrate resistance. The review
can identify which platform protections address the capability, what evidence
supports the claim and which residual risks remain. Out-of-scope attacks also
belong in the product's threat statement.

Package authentication does not protect a verifier or policy that an attacker
can replace. Guide section 2 traces that root-of-trust boundary.

Confidentiality choices depend on the storage architecture. Firmware in
physically accessible external flash has a different exposure from firmware
decrypted on demand. Guide section 10 compares these choices and traces
plaintext through distribution, service and execution.

## 2. Root of trust and boot paths

An analysis of the root of trust starts at reset. It traces the first code
that executes, the source of its trust anchor and policy, and the protections
against changes by the in-scope attacker. A loader in rewritable flash is not
a root of trust merely because it verifies SUF2 packages.

The analysis then covers each route that can load or execute code:

- Normal boot and every application slot or bank.
- Read-only memory (ROM) download, factory programming and alternate boot
  sources.
- Debug interfaces and external flash programming.
- Recovery firmware, update mode and service procedures.

Each route is acceptable only if it has equivalent authorization or is
unavailable to the attacker in the shipped configuration. A route that can
start unauthorized code defeats a verified-boot claim, even if ordinary SUF2
updates are authenticated.

Reflashing an application is not necessarily a bypass: an update path can
accept new applications while still requiring SUF2 authorization and checking
the installed image at boot. Reflashing the root verifier or its trust policy
is different. If the intended attacker can do that without an already trusted
authorization step, the device cannot claim SUF2 protection against that
attacker. A debug lock helps only if it also closes the relevant ROM,
programming and alternate-boot routes in the shipped configuration.

Products that update a loader need a separate trust and recovery policy. It
identifies the earlier trusted stage or hardware mechanism that authorizes
the change, the versions and images it may accept, and how rollback or
interruption is handled. A failed or rejected update needs to leave a trusted
boot or recovery path. If field updates are unsupported, state whether
authorized service can replace the loader without weakening the root of
trust, or whether loader failure requires unit replacement. A SUF2
application-package signature alone does not authorize replacing the verifier
or its policy.

### MCU readout and debug-access examples

These controls address related risks but are not equivalent security levels.
A part-specific review compares what an unauthenticated operator can do after
reset, what an authorized technician can do, and what data survives recovery.

- **[STM32F4 (RM0090 V22.0, 28 May 2026,
  §3.7.3)](https://www.st.com/resource/en/reference_manual/rm0090-stm32f405415-stm32f407417-stm32f427437-and-stm32f429439-advanced-arm-based-32-bit-mcus-stmicroelectronics.pdf):**
  For the STM32F405xx/407xx, F415xx/417xx, F42xxx and F43xxx parts covered by
  RM0090, readout protection (RDP) Level 1 to Level 0 regression triggers
  mass erase; Level 2 is irreversible. The protection choice therefore depends
  on whether erase-before-reuse is acceptable.
- **[Renesas RA6M5 Security Manual (dated August 25, 2025;
  PBPS/PBPS_SEC)](https://www.renesas.com/en/document/apn/ra6m5-mcu-group-security-manual):**
  TrustZone's Implementation Defined Attribution Unit (IDAU) sets which code
  flash and static random-access memory (SRAM) are Secure or Non-secure.
  Its permanent block-protection discussion says programming PBPS/PBPS_SEC
  bits from 1 to 0 is irreversible and prevents the boot firmware's
  "Initialize" command from erasing the chip. Protected blocks are also not
  erased during the described return material authorization (RMA) process and
  may be visible to Renesas. These settings affect update, recovery and
  data-retention decisions.
- **[NXP RW61x (AN13814 Rev. 4.0, November 14, 2024, §§4.2.3 and
  6)](https://www.nxp.com/docs/en/application-note/AN13814.pdf):**
  Debug Authentication can restrict debug features and Secure/Non-secure
  domains. The note's DCFG_UUID setting (section 4.2.3) can require a debug
  credential to match the device UUID. This protects the debug interface, not
  software access to memory. RW61x also supports [on-the-fly decryption of
  external XIP flash](https://www.nxp.com/docs/en/application-note/AN13869.pdf).
- **[TI MSPM0G3507 (SLAU846F Rev. F, revised November 2026, §§1.4.2 and
  7.6)](https://www.ti.com/lit/ug/slau846f/slau846f.pdf):**
  Section 1.4.2 covers the Boot Configuration Routine; section 7.6 lists
  G350x flash-controller registers. Flash program/erase protection and debug
  readout policy are separate controls; the configured behavior, including
  erase and bootloader modes, determines their effect.

The linked document revisions were checked on 2026-12-04. Vendor manuals can
change; the exact revision and shipped configuration determine the behavior.
Debug/readout controls restrict access, write protection limits changes, and
encrypted XIP protects stored confidentiality. None proves the loader is
trusted or every boot path is closed, and settings cannot be transferred
between device families as if they were equivalent.

## 3. Key inventory and trust policy

An inventory is useful when it answers four questions for each key: its
purpose, who controls it, where it is kept, and which devices trust it. It can
also record what an attacker could do if the key were compromised.

There is no universally perfect key-management system. Controls move risk
between confidentiality, compromise scope, availability, serviceability and
operational complexity; reducing one risk can create another. The choice is
about managing impact, not eliminating every risk. For example:

- A fleet-wide master key simplifies production and package distribution, but
  its compromise affects every device that trusts it. Where every device
  holds or can use the same master, confidentiality is bounded by the least
  protected device: one compromise may expose the secret or enable its misuse
  across the fleet. Per-device keys can contain that impact, but increase
  provisioning, package-production and recovery complexity.
- A non-exportable secure-element key can make extraction harder, but the
  component may be unavailable, its operations may be limited, and software
  might still be able to request permitted operations.
- Irreversible debug or flash locks can narrow physical access, but can turn a
  provisioning mistake into an unrecoverable unit or make legitimate repair
  destructive.

The example boot-chain guides show this trade-off. The
[STM32F411](../implementers/secure-boot/stm32f411.md) and
[STM32H753](../implementers/secure-boot/stm32h753.md) guides keep one public key
in a loader protected by RDP Level 1 and write protection. Replacing it means
erasing and reprogramming each device, which suits one board but not a fleet, so
a product needs its own key management plan.

Asymmetric signatures let devices verify packages with public keys without
receiving the signing private key. This simplifies secret distribution, but
the public-key trust policy still needs protection. Signature verification can
also cost time and energy on a small MCU.

Symmetric encryption is efficient for bulk data, but producers and receivers
need access to the same secret or a protected way to use it.
SUF2 uses the Elliptic Curve Digital Signature Algorithm (ECDSA) for
signatures and Advanced Encryption Standard in Galois/Counter Mode (AES-GCM)
for optional encryption of selected transport blocks. See the
[cryptographic construction](../spec/suf2-specification.md#7-cryptographic-construction).
See guide section 6 for compromise response by key type.

Logs, crash dumps, debug access, factory stations and memory bugs are common
exposure paths for key material.

| Material | Purpose and boundary |
| --- | --- |
| Firmware signing private key | Authorizes package manifests; the signing process should keep it in the host signing environment, not on receivers or ordinary factory stations |
| Device verification public key and ID mapping | Lets the receiver verify signatures; public material, but replacement changes what firmware is trusted |
| Transit-encryption master key | Derives package keys; secret shared by authorized producers and receivers, so compromise scope follows its deployment |
| Derived package key | Decrypts encrypted package blocks; its exposure should match the product's stated key-protection requirements |
| Platform boot or recovery keys | Authenticate platform stages or service paths; separate from SUF2 keys unless the product explicitly defines and protects both roles |

A package key ID is a lookup label into protected local policy; it neither
creates nor revokes trust. Signing and encryption identifiers belong to
separate namespaces. Public verification keys need integrity protection
against replacement, not secrecy. Master keys need confidentiality and
integrity protection; their ID mappings need integrity protection.

## 4. Key generation, signing, and storage

Production signing keys are generally generated in a controlled signing
environment, not from public repository fixtures or on each device. Offline
signing or a hardware security module (HSM)-backed service can reduce
private-key exposure, but neither prevents misuse by an authorized signing
service or compromised release process. A production process can limit
signing to approved artifacts, separate release approval from key operation
where practical, and protect backups to the same standard as the primary key.

Device-side storage options suit different threat models:

| Option | Useful when | Important limitation |
| --- | --- | --- |
| Protected MCU storage, one-time programmable (OTP) memory or eFuse | The MCU can enforce read/write restrictions from the trusted boot path | Protections vary: some prevent readout, some prevent writes, and some are irreversible. They do not automatically authenticate the loader or close other boot paths. |
| Isolated execution environment | The product requires key operations to be separated from ordinary application access | The authorization policy needs to define callers and operations; isolation does not stop a compromised caller from abusing an allowed operation. |
| External secure element | Long-lived secret keys remain outside MCU flash | Component identity, bus behavior, access policy, availability and recovery still matter. |

A pre-provisioned secure element can simplify manufacturing by moving some key
generation and personalization out of the board-level production line. This
can reduce the number of long-lived secrets handled at the factory, while
increasing reliance on the supplier and its provisioning process. Product
selection includes the fitted part, its profile and device association, the
operations production firmware can request, and the plan for failed or
replacement components.

Examples to evaluate include:

- **[Microchip ATECC608C Trust
  Platform](https://onlinedocs.microchip.com/oxy/GUID-37C348DA-53FC-45CB-A3A3-9163D81C42E4-en-US-2/GUID-67185155-9838-416B-8F46-33923D075394.html):**
  Trust&GO, TrustFLEX and TrustCUSTOM use different provisioning models.
  Slot permissions, supported operations, credential ownership and locked
  settings vary by profile.
- **[NXP EdgeLock SE050](https://www.nxp.com/docs/en/data-sheet/SE050-DATASHEET.pdf):**
  Offers protected credential storage and cryptographic operations. Derivation
  support and boot/recovery access depend on the selected variant.
- **[Infineon OPTIGA Trust M
  Express](https://www.infineon.com/assets/row/public/documents/30/39/infineon-one-pager-optiga-trust-m-express-productbrochure-en.pdf):**
  Pre-provisioned device identity can simplify onboarding. A Transport Layer
  Security (TLS) identity does not establish support for a separate SUF2
  update master key or its required derivation.
- **[STSAFE-A110](https://www.st.com/en/secure-mcus/stsafe-a110.html):**
  Authentication and protected data-management services may fit some
  provisioning flows. Fit depends on enabled commands, key permissions,
  personalization ownership and how the MCU authenticates its connection.

Availability and provisioning profiles can change; product selection should
use the current part-specific datasheet and security manual. Development-kit
behavior alone does not establish how a production configuration behaves.

A secure element is useful when it performs a defined secret-key operation.
Non-exportability does not prevent the MCU from misusing a permitted operation.

The SUF2 crypto-port interfaces constrain hardware choices. The
[suf2_get_encryption_key API](../../firmware/suf2/include/port/suf2_key_port.h#L70)
writes the derived package key to a byte buffer, and
[suf2_gcm_start](../../firmware/suf2/include/port/suf2_crypto_port.h#L125)
accepts key bytes; neither API provides an opaque hardware-key handle.
Verification and derivation follow the
[specified cryptographic construction](../spec/suf2-specification.md#7-cryptographic-construction).
Hardware selection also depends on early-boot availability, latency, context
storage, concurrency and failure behavior. Substituting another key or
bypassing authentication when a hardware service fails changes the trust
policy.

### Key exposure across the MCU interface

The key and plaintext flow extends beyond the secure-element boundary. If the
MCU sends a master key to the component or receives a derived package key as
ordinary bytes, those values may be exposed in MCU RAM and on the connection
between the chips. An attacker able to probe the bus, use debug access, read
crash data or compromise MCU software may capture them. A non-exportable
master key still helps when derivation occurs inside the component, but the
derived key is exposed when the component returns it to the MCU.

A vendor-supported authenticated/encrypted channel may reduce bus snooping
where the selected parts support it, at the cost of endpoint provisioning,
bootstrapping and failure handling. It cannot stop a compromised MCU from
requesting operations its credentials permit. A custom secure-channel
protocol adds design and review burden; its coverage should not be assumed
without a vendor mechanism or independent analysis.

Throughput is another security design factor. Deriving once per encrypted
package may be inexpensive, while sending every encrypted block across a slow
bus for GCM can bottleneck updates. Keeping the derived key out of MCU RAM
requires a compatible hardware key-handle and data path for both derivation
and GCM. The port interfaces do not provide that path, so it would
require an API change. End-to-end update time, bus contention, reset and timeout
behavior depend on the production parts.

The repository's published [`secret/` fixtures](../../secret/README.md) are
public test keys, not production credentials. Production devices and signing
pipelines should not trust them.

## 5. Manufacturing and provisioning

Before production, the product team and manufacturer agree who installs the
first loader, trust anchors, product identity, key mappings and security
settings. They also define how a unit moves from unprovisioned to ready to
ship without unclear ownership or secret handling.

Manufacturing may use pre-provisioned components, a vendor-supported secure
firmware-install flow, or a contract manufacturer operating an approved
station. These models allocate custody differently; none removes the board
manufacturer's responsibility to verify the fitted component, device identity,
trust configuration and final shipped state. For example, [ST Secure Firmware
Install](https://www.st.com/resource/en/application_note/an4992-introduction-to-secure-firmware-install-sfi-for-stm32-mcus-stmicroelectronics.pdf)
on supported devices concerns factory installation; it does not replace SUF2
field-update authorization or verification after reset.

A typical provisioning flow covers:

1. **Part-specific profile.** The profile records MCU part and revision,
   loader version, signing-key ID, secure-element part and profile if used,
   lifecycle state and recovery policy.
2. **Credential custody.** Station permissions match the operations performed.
   A station installing an approved image does not need the release-signing
   private key. Credentials that reopen debug or change lifecycle state are
   handled as security-critical.
3. **Identity binding.** MCU and secure-element identifiers are associated
   with the product profile. Records contain identifiers and operation
   results, not passwords, private keys or derived package keys.
4. **Pre-lock verification.** The loader, expected trust anchor, cryptographic
   operation and authorized recovery are checked while failures can still be
   corrected. Irreversible settings are qualified on designated test units.
5. **Protection and read-back.** After protections are applied, the state is
   read back independently after reset; a station's success response alone
   does not establish the final boot policy.
6. **Interruption handling.** Power or network loss during personalization
   leaves the unit resumable under the same identity or quarantined. It does
   not create duplicate identities or mark a partially provisioned unit ready
   to ship.

Irreversible operations are easier to review when separate from ordinary
build or update commands. Repair and return policies also need to address
restricted debug, customer-data erasure and unit replacement.

### Provisioning safety gate

Before any hardware write, record the exact part and silicon revision, board
and flash configuration, source revision, SDK/tool versions, image hashes,
public-key fingerprints and existing security settings. Use a read-only
inspection procedure verified for those tool versions.

An approved procedure specifies operation order, expected settings, readback,
stop conditions and recovery/service policy. Authorization must identify the
target and operation; a request to build a demo is not permission to flash or
lock it. Qualify irreversible changes on designated, explicitly authorized
units before applying them to products.

OTP, eFuse, option-byte and RDP changes are not automated by the demo guides.
Some security-enabled firmware provisions settings on first boot: flashing
and resetting it is itself a provisioning operation. Ordinary demo flash
commands are not secure-provisioning procedures, and `SUF2_PRODUCTION` is a
build guard, not hardware protection.

Keep private keys, AES secrets and generated secret headers out of repository
records. Protect key-bearing backups and binaries outside published records.

## 6. Key lifecycle and compromise response

Key rotation is difficult to add after shipment, and it affects both update
authorization and recovery. **Full field rotation** (installing a replacement
key) differs from the narrower ability to stop accepting a compromised key.
A new trust anchor can arrive only through an already trusted path or physical
service.

SUF2 has no built-in key-transition or revocation mechanism. Preloading a
second verification key permits both keys; it does not retire the first.

- **Without full field rotation,** the product still needs a defined response
  to a leaked key. Options include suspending official releases, removing the
  key from protected device policy through a trusted field update or authorized
  physical service, replacing affected devices, or accepting a defined period
  of exposure. Suspending releases alone does not revoke the key: a device
  that still trusts it can continue accepting its packages through any
  available update or recovery path. Remote revocation without replacement-key
  installation is a narrower capability than full field rotation.
- **With full field rotation,** the design identifies the independent
  authority that can authorize a trust-policy update, how that update resists
  rollback and interruption, when the new key becomes active, and how the old
  key is retired. A compromised key cannot safely authorize its own
  replacement; the design needs a separate recovery authority or a
  physical-service path.

When a signing key is removed from protected trust policy, an already-installed
image trusted only by that key must be rejected before its next application
start. To recover, a trusted path needs to remain reachable without starting
that now-ineligible application, and be able to install and start an image
signed by a current key.

Delivery depends on the key type. A replacement signing public key needs an
authenticated trust-policy update; encrypting its bytes is not a substitute.
A new encryption master is secret, so its delivery may use controlled
physical provisioning or device-specific protected wrapping, together with a
producer-side transition plan. SUF2 defines neither key-update flow. A
signature does not make a fleet-wide secret in an ordinary firmware package
confidential.

The consequences of compromise differ by role:

- **Signing private key:** an attacker can authorize packages accepted by
  devices trusting that key. The response needs to stop acceptance through
  an already trusted policy-change mechanism, or use physical service or
  replacement if no such mechanism exists.
- **Encryption master:** an attacker can derive package keys for that master
  and matching salts, expose encrypted package contents, and create valid
  transport tags. This does not by itself create a valid manifest signature.
  Recovery includes replacing the master and identifying which producers and
  devices shared it.
- **Device verification public key:** it is not secret, but replacement can
  redirect trust. Its storage and authorization mapping need integrity
  protection.
- **Device or secure-element loss:** determine whether credentials are
  device-specific or shared. The response may also need to revoke separate
  identity-service access and account for other devices trusting common keys.

SUF2 also does not define recovery after a failed key change or erasure of
retired keys from hardware. Those behaviors belong in the product's trust and
recovery design.

## 7. Storage map and write protection

A storage map describes the device's actual regions and erase/program units,
along with who can read, erase or program each one. The design generally
protects the loader, trust anchors and boot policy from application writes
unless a trusted update mechanism owns them. Candidate writes are limited by
local policy; signed addresses do not authorize writes to loader, policy or
recovery storage. The signed manifest and its destination association stay
with the image they authorize, while commit records need protection against
partial writes, replay and accidental erase. Recovery placement and flash
erase granularity also matter: an application-sector erase should not destroy
the only trusted recovery path, and excluded gaps need preservation when a
physical erase unit spans them.

Application access to the trust policy that authorizes its replacement defeats
that boundary (see section 2). Hardware tests provide evidence for write
protection and sector preservation; source-level range checks alone do not
establish hardware enforcement.

## 8. Installation, power loss, and trusted recovery

The SUF2 commit sequence keeps a candidate ineligible until its signed
manifest is present and the destination and installed image have been
verified ([SUF2 specification §9.1](../spec/suf2-specification.md#91-candidate-verification-and-commit)).
The manifest and its destination association are then retained with the
image. SUF2 specification §9.2 requires the installed bytes to be checked
again before every application start; an install-time check cannot detect
later changes.

Single-slot updates use less storage, but a destructive write can destroy the
previous application. Dual-slot updates can preserve it while staging a
candidate, at the cost of protected slot-selection and commit state. Both
slots need the same verification policy; an inactive slot is not safe if an
alternate boot path can select it without verification.

Product plans commonly distinguish two availability promises:

- **The previous image survives:** interruption leaves the old image intact
  and eligible.
- **The device can accept another authorized image:** the old image may be
  lost, but a trusted recovery path remains able to install a newly authorized
  image.

The relevant promise depends on where and how the product is used. A
USB-serviced instrument may recover after losing its application if a trusted
loader remains available and someone can reconnect it. A sealed remote device
may be stranded by the same failure if it cannot boot its update client or
reach the update service. These are access assumptions, not package-format
properties.

- **Local USB update:** Recovery assumes someone can reach the device, provide
  power and a working USB host, enter the recovery loader, and use a trusted
  loader whose authorization state is intact. If those conditions hold, a
  lost application may be replaceable without preserving the old one. A
  damaged loader, inaccessible device or unavailable trust key can still
  prevent recovery.
- **Over-the-air (OTA) update:** Recovery assumes the device can run a trusted
  update path, reach the service, authenticate the update and maintain power
  and network access. A failed update can leave a remote device unreachable.
  An untouched previous image may help when rollback policy allows it; an
  independent recovery path is another option. If the update path runs in the
  application that key-retirement policy has made ineligible, it cannot
  provide recovery. The product needs a trusted pre-application OTA path, a
  separate route such as authorized physical service, or an explicit
  limitation that remote recovery is unavailable. Health checks, fallback and
  rollback policy need to work together.

These are examples, not guarantees of USB or OTA. The product's recovery
claim describes the access and network assumptions that hold in the field,
and which failures require hands-on service or replacement.

The [secure boot lifecycle](../reference/secure-boot-lifecycle.md) describes
the general stages. Guide section 11 lists evidence to collect; tests should
show which recovery promise the product actually provides.

## 9. Rollback and policy freshness

A product that rejects older images compares the signed `security_version`
against a protected monotonic floor only after signature verification.
Advancing that floor is a separate durable operation coordinated with image
commit:

- Advancing before the new image is durably eligible can make the old image
  unacceptable after a power failure.
- Advancing only after booting the new image leaves a window in which the old
  image may still be accepted.
- The commit/recovery state machine must define how to finish or safely recover
  each interrupted transition without booting below the enforced floor.

The same freshness issue applies to trust anchors, key mappings and
boot/recovery policy. An old but correctly signed policy update can restore a
retired key unless policy versions are also protected against rollback.

See [SUF2 specification §6.3](../spec/suf2-specification.md#63-signed-security-version)
and [platform trust-chain requirements](../reference/trust-chain.md) for the
security-version field and its platform boundary.

## 10. Firmware confidentiality

Confidentiality depends on the firmware's whole journey, not just where it is
stored. A product review traces distribution, staging, installation, service
and execution, noting where plaintext exists, who can read it, and whether
the bytes checked at boot are the bytes that execute.

| Storage design | Confidentiality consequence |
| --- | --- |
| Plaintext image in removable external flash | Physical access to the flash can expose the installed firmware. Encrypting the SUF2 package does not protect the installed copy after the receiver decrypts and writes it. |
| Encrypted SUF2 package, plaintext installed image | Helps protect package contents during distribution or transfer; provides little protection against later extraction of the installed flash. |
| Hardware-backed external-flash encryption, including execute-in-place (XIP) | Protects stored bytes only when key handling and decryption paths are controlled; does not authenticate the image. |

Some MCUs decrypt external flash on demand (encrypted XIP), leaving ciphertext
at rest while code runs. This can reduce raw-flash disclosure only if the key
and plaintext paths are protected; debug access, unrestricted decryption or
MCU compromise may still expose plaintext. The selected MCU and XIP mode
determine the required interface and what happens if the key, flash or
encryption engine is unavailable. Storage encryption is separate from SUF2
package encryption and does not replace signature verification.

For a verified-boot claim, the verifier authenticates and hashes plaintext
that must remain unchanged through handoff. With external XIP, checking flash
and then executing from it can involve separate reads and decryption. If the
contents or mapping can change between those operations, the processor may
execute bytes different from those checked. Platform protections therefore
need to preserve the same executable view through handoff. Plaintext exposure
also includes buffers, staging, caches/RAM, logs, service tools, debug access,
recovery and running memory; protecting raw flash alone does not hide it.

## 11. Production acceptance and evidence

A product claim is supported by evidence from the applicable chip, board
revision and production configuration. The evidence record includes test
results and limitations; a successful build or host test alone does not
establish hardware behavior.

The table is a fill-in template, not sample evidence. Its blank row can be
duplicated for each distinct claim and attacker scope.

| Claim and attacker | Decision and rationale | Production configuration | Test, result and dated evidence | Residual risk and accountable owner |
| --- | --- | --- | --- | --- |
| _[Claim and attacker capabilities]_ | _[Decision and rationale]_ | _[Part, revision and settings]_ | _[Test, result, date and evidence link]_ | _[Residual risk and named owner]_ |

Per-unit, non-destructive acceptance can compare board identity, provisioning
profile and expected key operations with manufacturing records. The final
debug/lifecycle state is checked after reset. Qualification tests on
designated units can provide evidence that:

- A cold reset starts the authorized loader and application.
- Production firmware is accepted, while packages signed by public development
  keys and other untrusted packages are rejected on every update and recovery
  path.
- The verifier, its keys and policy cannot be replaced through attacker-reachable
  debug, ROM, service or application writes. Include compromised application
  code when that attacker is in scope.
- ROM programming, alternate boot and service interfaces follow the claimed
  policy; a locked SWD interface alone does not establish that result.
- **Verified-boot integrity:** A test starts with an accepted image and valid
  retained manifest, then changes one byte in a signed region while leaving
  the manifest, protected policy, slot metadata and other inputs valid. It
  exercises reset and each supported non-reset application-start path, such
  as a slot switch or recovery handoff. The modified image is rejected before
  the application starts; the unchanged image passes each path as a control.
- **Rollback floor (if enforced):** Evidence includes a correctly signed image
  below the protected `security_version` floor, with its target, manifest,
  digest and other policy valid. The platform rejects it because of the
  floor, while an otherwise valid image at or above the floor passes. After
  the floor advances, confirm that a previously eligible below-floor image
  cannot start through slot selection or fallback. Interrupt the floor/image
  transaction immediately before and after each durable state change in the
  product's state machine, including floor advancement and eligibility commit.
  At each cut point, confirm that no below-floor image starts and the promised
  boot or recovery path remains available.
- **Key retirement (if supported):** After the retired key is removed from
  protected policy, a new otherwise valid image trusted only by that key is
  rejected. A separate test uses a device that had accepted and was running
  an image trusted only by the retired key; it is rejected before its next
  application start, after reset and through each supported non-reset path.
  An otherwise valid current-key recovery image remains accepted, installable
  and startable without starting the retired-key application. For products
  that promise OTA recovery, exercise the trusted pre-application path; for
  other products, exercise the documented independent recovery route.
- Writes remain within authorized regions, and excluded bytes are preserved
  when physical erase units extend beyond signed ranges.
- For encrypted external memory, tests show what raw flash reads and
  debug/service paths reveal about plaintext and decryption keys. Storage
  encryption is not assumed to authenticate ciphertext. A device-binding
  claim is tested with copied flash on a different device.
- Power or connectivity interruptions are tested during provisioning and
  update stages, including reception, erase/program, manifest/commit and
  recovery. Rejected updates and an authorized image that fails its health
  check are also included. The device reaches its stated recovery outcome:
  the previous image remains eligible, or another authorized image can be
  installed.
- If encrypted updates are enabled, tests show the intended derivation path,
  rejection of invalid tags, and key exposure consistent with the product's
  claim about MCU RAM.
- Recovery testing confirms that firmware, credentials and customer data are
  retained or erased as the service policy states, without silently reopening
  debug or weakening trust.
- Loader failure and signing-key loss reach the stated service outcome,
  including unit replacement where necessary. No recovery promise relies on
  a path removed by locking.

Destructive recovery, irreversible lifecycle transitions and
power-interruption testing are suited to designated qualification units.
Qualification is repeated after relevant silicon, loader,
provisioning-profile or factory-process changes. Records exclude secrets and
include firmware revisions, provisioning state, tool versions, observed
results and failure disposition. See
[support and validation](../project/support-and-validation.md) for the
project's implementation evidence, which is not product acceptance evidence.

Board-specific criteria are in the
[target hardening guides](../implementers/building-demos.md#7-plan-boot-chain-hardening).
Put executable procedures in the matching [RP2](../tests/rp2-hardware-test-plan.md),
[STM32](../tests/stm32-hardware-test-plan.md) or
[ESP32-S3](../tests/esp32s3-hardware-test-plan.md) hardware plan. Existing demo
procedures do not establish protected-boot qualification.
Store observations in [dated test records](../tests/records/) named
`YYYY-MM-DD-<purpose>[-<context>].md`, including failures, limitations and unrun
checks. Builds, dry runs and portable-library tests are not hardware validation.

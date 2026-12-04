# Platform security considerations

Before shipping a product, decide what you need to protect, who might attack
it, and what happens when something goes wrong. This guide helps product teams
work through the boot path, key handling, manufacturing and recovery, and
identify evidence that the protections work. It is advisory: it does not add
requirements to the SUF2 profile, recommend a particular chip, or describe
protections enabled by the demos. Named devices are examples to evaluate, not
interchangeable recommendations.

The [security design](security-design.md) explains what SUF2 covers and what
the platform must supply. The [secure boot trust chain](../reference/trust-chain.md)
describes the general verified-boot claim. The
[secure boot lifecycle](../reference/secure-boot-lifecycle.md) covers update
and recovery stages, while the
[platform integration notes](../implementers/platform-integration.md) describe
the current demos. This guide focuses on product-specific decisions.

## 1. Security claim and responsibilities

Start with the claim: which attacker are you trying to stop, and what do you
need to protect? Authenticated updates, verified boot and firmware
confidentiality are separate claims; one does not automatically provide the
others.

| Claim | SUF2 profile | Additional platform controls |
| --- | --- | --- |
| Authenticated updates | Defines package signing and receiver checks in the [specification](../spec/suf2-specification.md) | Protect the verifier, trusted public key and local product/write policy; apply them on each update path |
| Verified boot | Specifies installed-image verification on every boot | Establish a protected root of trust, cover every boot/debug/recovery route, and preserve the checked bytes through handoff |
| Firmware confidentiality | Optional encryption of selected package content in transit | Separately protect production distribution, staging, installed storage, service interfaces and running memory as required |

Be specific about the attacker. Someone sending a malicious package, someone
who has compromised the application, and someone with physical debug access
pose different threats. Decide who owns signing, device policy, manufacturing,
recovery and evidence. A control is useful only if it resists the attacker
you have in scope.

Distinguish reflashing the application through an authenticated update path
from replacing the verifier. If a person with physical access can use debug,
ROM programming, removable flash or another route to replace the loader,
trust anchor or boot policy with attacker-controlled contents, they can remove
or bypass the checks that protect later firmware. SUF2 signatures, package
encryption and an external secure element do not compensate for an
unprotected root of trust. Either protect every route that can modify or bypass
that root against the attacker in scope, or explicitly exclude that attacker
from the product's security claim.

Choose the storage architecture before deciding whether encryption meets the
product's confidentiality goal. A product with firmware in physically
accessible external flash has a different exposure from one whose MCU
decrypts protected external memory on demand. The intended attacker matters:
if users or service personnel can easily reach and remove the flash, assume
they can read any plaintext stored there.

| Storage design | Confidentiality consequence |
| --- | --- |
| Plaintext image in removable external flash | Physical access to the flash can expose the installed firmware. Encrypting the SUF2 package does not protect the installed copy after the receiver decrypts and writes it. |
| Encrypted SUF2 package, plaintext installed image | Helps protect package contents during distribution or transfer; provides little protection against later extraction of the installed flash. |
| Hardware-backed external-flash encryption or encrypted XIP | Can make a raw flash dump less useful if the decryption key and policy are protected inside the MCU and alternate/debug paths cannot expose plaintext. Verify the exact device and configuration. |

Some modern MCUs and SoCs can decrypt external memory on demand, including
execute-in-place (XIP) designs. In that architecture, ciphertext can remain in
external flash while the processor sees decrypted instructions or data. This
can materially improve protection against someone who can remove or read the
flash, but it does not help if the attacker can obtain the key, invoke an
unrestricted decrypt path, read plaintext through debug or compromise the MCU
while it is running. This is platform-level storage encryption, not SUF2
package encryption or a feature of the current demo loaders. Hardware
encryption also does not replace SUF2 signature verification: confidentiality
and authorization are separate properties.

| Product requirement | Control to evaluate | What is not sufficient |
| --- | --- | --- |
| Only authorized firmware may run | Protected first verifier, integrity-protected signing trust anchor, verification on every permitted boot path | Disabling debug alone, verifying only when a package arrives, or leaving a route that can replace the verifier |
| Installed firmware must not be readable through production interfaces | MCU readout, debug-access and ROM programming policies for the exact part | Removing a debug header or disabling a debugger in the development project |
| Transit-encryption master key must not be exposed to ordinary application code | Isolated MCU key service or secure element that performs the required derivation | Encrypting updates in transit while keeping the master key in application-readable flash |
| Derived package key must never enter MCU RAM | Hardware-backed decryption path using key handles through GCM | Protecting only the master key while returning the derived key to MCU memory |
| Returned unit must be serviceable without disclosing customer data | Defined service policy: authenticated limited debug, erase-before-reuse, or replacement | Assuming "locked" means either "recoverable" or "permanently closed" |

## 2. Root of trust and boot paths

Start at reset: identify the first code that executes, where its trust anchor
and policy come from, and what prevents the attacker in scope from changing
them. Follow the chain to the SUF2 loader and application. A loader in
rewritable flash is not a root of trust merely because it verifies SUF2
packages.

Then examine each route that can load or execute code:

- Normal boot and every application slot or bank.
- ROM download, factory programming and alternate boot sources.
- Debug interfaces and external flash programming.
- Recovery firmware, update mode and service procedures.

For each route, determine whether it enforces equivalent authorization or is
unavailable to the attacker in the shipped configuration. A path that can
start unauthorized code defeats a verified-boot claim, even if ordinary SUF2
updates are authenticated.

Reflashing an application is not necessarily a bypass: an update path can
accept new applications while still requiring SUF2 authorization and checking
the installed image at boot. Reflashing the root verifier or its trust policy
is different. If the intended attacker can do that without an already trusted
authorization step, the device cannot claim SUF2 protection against that
attacker. A debug lock helps only if it also closes the relevant ROM,
programming and alternate-boot routes in the shipped configuration.

### MCU readout and debug-access examples

These controls address related risks but are not equivalent security levels.
For each exact part, ask what an unauthenticated operator can do after reset,
what an authorized technician can do, and what data survives recovery.

| MCU example | Mechanism to evaluate | Production and service questions |
| --- | --- | --- |
| [STM32F4](https://community.st.com/t5/stm32-mcus/how-to-change-the-readout-protection-on-stm32f4/ta-p/49410) | Readout protection (RDP) restricts external access to protected memory. On documented STM32F4 devices, reducing protection from Level 1 to Level 0 triggers mass erase; Level 2 is irreversible. | Does erase-before-reuse meet repair needs? Verify the exact part's reference manual and errata; do not copy option-byte settings across STM32 families. |
| [Renesas RA6M5](https://www.renesas.com/en/document/apn/ra6m5-mcu-group-security-manual) | TrustZone IDAU assigns Secure/Non-secure boundaries for code flash and SRAM. PBPS/PBPS_SEC can make selected code-flash blocks permanently non-programmable/non-erasable; device lifecycle state also governs debug access. | Decide which regions need Secure attribution and which blocks must be permanently protected. Permanent settings constrain updates and recovery; verify debug/programming access in the shipped lifecycle state. |
| [NXP RW61x](https://www.nxp.com/docs/en/application-note/AN13814.pdf) | Debug Authentication can grant or restrict invasive/non-invasive and Secure/Non-secure debug domains; credentials may be bound to the device UUID. This protects access through the debug path, not every software access to memory. | Configure and test the exact debug domains and credential policy. RW61x also has a separate [on-the-fly decrypt path for external XIP flash](https://www.nxp.com/docs/en/application-note/AN13869.pdf); do not confuse that with debug authentication. |
| [TI MSPM0G3507](https://www.ti.com/lit/ug/slaaeo4/slaaeo4.pdf) | BCR/NONMAIN debug policy can restrict SWD access; MAIN flash static write-protection can block program/erase of selected sectors. Write protection is not the same as readout confidentiality. | Check the exact [debug policy](https://www.ti.com/lit/ug/slau846b/slau846b.pdf), sector protection and NONMAIN lock after reset. Test mass erase, factory reset and BSL separately; determine which operations restore debug access or configuration. |

These controls provide different properties. Debug authentication or readout
protection limits access through a particular interface; flash write protection
limits modification; encrypted XIP protects stored confidentiality. None
alone proves the loader is authenticated, that all boot paths are closed, or
that application software cannot access plaintext.

Readout protection is not verified boot. A blocked debugger does not show
that application code cannot replace the loader, that ROM programming is
closed, or that recovery rejects unauthorized firmware.

## 3. Key inventory and trust policy

For each key, write down its purpose, owner, location, permitted use and
scope. Most importantly, note which devices trust it and what an attacker
could do if it were compromised.

There is no universally perfect key-management system. Controls move risk
between confidentiality, compromise scope, availability, serviceability and
operational complexity; reducing one risk can create another. Treat the choice
as prioritizing and managing impact, not eliminating every risk. For example:

- A fleet-wide master key simplifies production and package distribution, but
  its compromise affects every device that trusts it. Per-device keys can
  contain that impact, but increase provisioning, package-production and
  recovery complexity.
- A non-exportable secure-element key can make extraction harder, but the
  component may be unavailable, its operations may be limited, and software
  might still be able to request permitted operations. The current SUF2
  interface also returns derived package keys as bytes.
- Irreversible debug or flash locks can narrow physical access, but can turn a
  provisioning mistake into an unrecoverable unit or make legitimate repair
  destructive.
- Preloading a replacement verification key can make a transition possible,
  but both old and new keys remain trusted until the old one is actually
  removed from protected policy.

The cryptography you choose affects who must hold secrets and how much work
the device must do. With asymmetric signatures, devices can verify packages
using public keys without receiving the signing private key. That simplifies
secret distribution, but the public-key trust policy still needs to be
authenticated and protected. A compromised signing key can affect every
device that trusts it. Signature operations may also cost more time and energy
on a small MCU; measure the selected implementation instead of assuming
hardware acceleration.

Symmetric cryptography is generally efficient for bulk data, but every
producer and receiver that needs the operation must be provisioned with the
secret or with a protected way to use it. Sharing one master simplifies
distribution while increasing the impact of its exposure; device-specific
masters reduce that scope at the cost of more provisioning and package
management. SUF2 uses asymmetric ECDSA signatures for package authorization
and optional symmetric AES-GCM encryption for selected transport blocks, as
defined in the
[cryptographic construction](../spec/suf2-specification.md#7-cryptographic-construction).
A leaked signing private key can authorize firmware accepted by trusting
devices. A leaked encryption master can expose packages encrypted under it and
enable valid transport tags, but cannot by itself create a valid manifest
signature.

Treat key-handling flaws as potentially high-impact security failures, not
only as local software defects. A log, crash dump, debug path, factory station
or memory bug that exposes a widely shared key can affect many devices; assess
the key's role, deployment scope and available response to determine its
actual impact.

There is no control set that removes every risk. For each choice, be clear
about what the design prioritizes, what risk remains, and how the product
recovers if a control or its supporting service is unavailable.

| Material | Purpose and boundary |
| --- | --- |
| Firmware signing private key | Authorizes package manifests; keep in the host signing environment, never on the receiver or an ordinary factory station |
| Device verification public key and ID mapping | Lets the receiver verify signatures; public material, but replacement changes what firmware is trusted |
| Transit-encryption master key | Derives package keys; secret shared by authorized producers and receivers, so compromise scope follows its deployment |
| Derived package key | Decrypts encrypted package blocks; scoped to a package, but the current library interface returns it as bytes |
| Platform boot or recovery keys | Authenticate platform stages or service paths; separate from SUF2 keys unless the product explicitly defines and protects both roles |

A package key ID selects among keys trusted by local policy; it cannot
introduce a trust anchor. Keep signing and encryption identifiers and
assignments distinct. Public verification keys need integrity protection
against replacement, not secrecy. Keep signing private keys off the receiver.
Encryption master keys need confidentiality, and their ID mapping and
authorization policy need integrity protection.

## 4. Key generation, signing, and storage

Generate production signing keys in a controlled signing environment, not
from the public repository fixtures or on each device. Offline signing or an
HSM-backed service can reduce private-key exposure; neither prevents misuse by
an authorized signing service or compromised release process. Restrict signing
to approved artifacts, separate release approval from key operation where
practical, and protect any backup to the same standard as the primary key.

For a signed-only receiver, the public key need not be secret. Protect its
integrity: an attacker who can replace it can redirect authorization to a
different signer. For an encryption master, protect confidentiality as well
as the policy that authorizes derivation. Minimize how many producers and
devices share each master; the fleet scope determines the impact of a leak.

On the device, choose storage to match the threat model:

| Option | Useful when | Important limitation |
| --- | --- | --- |
| Protected MCU storage, OTP or eFuse | The MCU can enforce read/write restrictions from the trusted boot path | Protections vary: some prevent readout, some prevent writes, and some are irreversible. They do not automatically authenticate the loader or close other boot paths. |
| Isolated execution environment | Key operations must be separated from ordinary application access | Define which callers and operations are authorized; isolation does not stop a compromised caller from abusing an allowed operation. |
| External secure element | Long-lived secret keys should remain outside MCU flash | It cannot protect the loader by itself. Component identity, bus behavior, access policy, availability and recovery still matter. |

A pre-provisioned secure element can simplify manufacturing by moving some key
generation and personalization out of the board-level production line. This
can reduce the number of long-lived secrets handled at the factory. It also
means relying on the supplier and its provisioning process. You still need to
check the fitted part, its profile, its association with the device and the
operations production firmware can request. Decide how to handle failed
components and replacements.

Examples to evaluate include:

| Secure-element example | Why evaluate it | What to verify on the ordered configuration |
| --- | --- | --- |
| [Microchip ATECC608C Trust Platform](https://onlinedocs.microchip.com/oxy/GUID-37C348DA-53FC-45CB-A3A3-9163D81C42E4-en-US-2/GUID-67185155-9838-416B-8F46-33923D075394.html) | Trust&GO, TrustFLEX and TrustCUSTOM represent different provisioning and configuration models. | Check slot permissions, supported operations, credential ownership and which settings are locked before delivery. |
| [NXP EdgeLock SE050](https://www.nxp.com/docs/en/data-sheet/SE050-DATASHEET.pdf) | Provides protected credential storage and cryptographic operations; provisioning and credential-management options are also relevant. | Confirm the variant, required derivation, key-use policy, and whether boot and recovery code can invoke it. |
| [Infineon OPTIGA Trust M Express](https://www.infineon.com/assets/row/public/documents/30/39/infineon-one-pager-optiga-trust-m-express-productbrochure-en.pdf) | Pre-provisioned device identity can simplify identity onboarding. | A TLS identity does not establish support for a separate SUF2 update master key or its required derivation; verify the production profile. |
| [STSAFE-A110](https://www.st.com/en/secure-mcus/stsafe-a110.html) | Authentication and protected data-management services with personalization options may fit some product flows. | Check enabled commands and key permissions, who personalizes the device, and how the MCU authenticates its connection. |

These examples are not endorsements. Confirm current availability, exact
part, provisioning profile, datasheet and security manual with the vendor
before selecting a component. Evaluate production parts and configuration,
not only development-kit demonstrations.

For signed-only SUF2 reception, the receiver uses a public verification key;
a separate secure element is not needed merely to keep that public key secret.
An external secure element may help protect a transit-encryption master key,
but non-exportability alone does not prevent unauthorized use or protect a
loader that can be replaced.

Check exact compatibility before choosing hardware. The current [key port](../../firmware/suf2/include/port/suf2_key_port.h)
returns the derived package key as bytes, and the [crypto port](../../firmware/suf2/include/port/suf2_crypto_port.h)
accepts key bytes for GCM; it does not provide a hardware-key-handle API.
Verification and derivation must follow the
[specified cryptographic construction](../spec/suf2-specification.md#7-cryptographic-construction).
Account for early-boot availability, latency, context storage, concurrency and
provider failure. Do not substitute another key or bypass authentication if
the hardware service fails.

### Key exposure across the MCU interface

Draw the key and plaintext flow, not just the secure-element boundary. If the
MCU sends a master key to the component, or receives a derived package key as
ordinary bytes, those values may be exposed in MCU RAM and on the connection
between the chips. An attacker able to probe that bus, use debug access, read
crash data or compromise MCU software may capture them. A non-exportable
master key still helps if derivation occurs inside the component, but it does
not mean the derived package key remains protected when the component returns
it to the MCU.

A vendor-supported authenticated/encrypted channel may reduce bus snooping
risk where the selected parts support it, but it adds endpoint provisioning,
bootstrapping and failure handling. It also cannot stop a compromised MCU
from requesting operations that its credentials permit. Do not invent a
custom secure-channel protocol; check the vendor's exact mechanism and threat
coverage.

Consider throughput as part of the security decision. Deriving once per
encrypted package may be inexpensive, while sending every encrypted block
across a slow bus for GCM can become an update bottleneck. If the requirement
is that the derived key never enter MCU RAM, derivation and GCM both need a
compatible hardware key-handle/data path. The current SUF2 ports do not
provide that path, so this is a design change to assess and validate, not a
configuration option. Measure end-to-end update time, bus contention, reset
and timeout behavior on the production parts.

The repository's published [`secret/` fixtures](../../secret/README.md) are
public test keys. Production devices and signing pipelines must not trust or
use them as product credentials.

## 5. Manufacturing and provisioning

Before production starts, decide who is allowed to install the first loader,
trust anchors, product identity, key mappings and security settings. Agree on
the steps that take a unit from unprovisioned to ready to ship.

Manufacturing may use pre-provisioned components, a vendor-supported secure
firmware-install flow, or a contract manufacturer operating an approved
station. These models allocate custody differently; none removes the board
manufacturer's responsibility to verify the fitted component, device identity,
trust configuration and final shipped state. For example, [ST Secure Firmware
Install](https://www.st.com/resource/en/application_note/an4992-introduction-to-secure-firmware-install-sfi-for-stm32-mcus-stmicroelectronics.pdf)
on supported devices concerns factory installation; it does not replace SUF2
field-update authorization or verification after reset.

Define and verify the sequence:

1. **Approve a part-specific profile.** Record MCU part/revision, loader
   version, signing-key ID, optional secure-element part/profile, lifecycle
   state and recovery policy.
2. **Establish credential custody.** Limit station permissions to the
   operations it performs. A station installing an approved image does not
   need the release-signing private key. Treat credentials that can reopen
   debug or change lifecycle state as security-critical.
3. **Install and bind identities.** Associate MCU and secure-element
   identifiers with the product profile. Record identifiers and operation
   results, never passwords, private keys or derived package keys.
4. **Verify before irreversible closure.** Check the loader, expected trust
   anchor, cryptographic operation and authorized recovery while failures can
   still be corrected. Qualify irreversible settings on designated test units.
5. **Apply protections, reset and read back.** Verify the state after reset
   independently; a station's programming-success response is not proof that
   the final boot policy is active.
6. **Fail safe on interruption.** Power or network loss during personalization
   must leave a unit resumable under the same identity or quarantined. It must
   not create duplicate identities or mark a partially provisioned unit
   shippable.

Record irreversible operations as deliberate manufacturing actions; do not
hide them in ordinary build or update commands. Define how a partially
provisioned unit is detected, isolated and recovered. Logs and production
records should identify the device and operation without recording secrets.

## 6. Key lifecycle and compromise response

Make the rotation decision before the loader, storage and manufacturing
process are fixed: must a shipped device be able to replace a key or trust
policy without physical service? The answer affects update authorization and
recovery too. It may be difficult or impossible to add later. A device can
accept a new trust anchor only through a path it already trusts, or through
physical reprovisioning.

SUF2 has no built-in key-transition or revocation mechanism. Preloading a
second verification key permits both keys; it does not retire the first. A
key ID is a local lookup label, not a revocation command. Do not leave this
decision implicit:

- **If field rotation is not supported,** record that limitation and decide
  what happens if each key type leaks. Options may include physical service,
  device replacement, stopping updates, or accepting a defined period of
  exposure. Identify the affected products and fleet scope, and do not imply
  that changing a package's key ID can revoke a compromised key.
- **If field rotation is required,** design and validate the trust-policy
  update path before shipment. Specify which independent authority can
  authorize it, how the update is protected against rollback and interruption,
  when the new key becomes active, and how the old key is actually retired.
  If the only authority for changing trust is the key that has been
  compromised, it cannot safely authorize its own replacement; provide a
  separate protected recovery authority or a physical-service path.

Plan delivery by key type. A replacement signing public key needs an
authenticated trust-policy update, not just encryption of the key bytes. A
new encryption master is secret: define how each device receives it, such as
through controlled physical provisioning or device-specific protected
wrapping, and how producers switch to it. The SUF2 package format does not
define either key-update flow. Never put a fleet-wide secret in an ordinary
firmware package on the assumption that its signature makes the secret
confidential.

The consequences of compromise differ by role:

- **Signing private key:** an attacker can authorize packages accepted by
  devices trusting that key. Stop acceptance by changing protected device
  trust policy through an already trusted mechanism, or use physical service
  or replacement if no such mechanism exists.
- **Encryption master:** an attacker can derive package keys for that master
  and matching salts, expose encrypted package contents, and create valid
  transport tags. This does not by itself create a valid manifest signature.
  Replace the master and assess which producers and devices shared it.
- **Device verification public key:** it is not secret, but replacement can
  redirect trust. Protect its storage and the policy that maps its ID to
  authorization.
- **Device or secure-element loss:** determine whether credentials are
  device-specific or shared, revoke any separate identity-service access, and
  account for remaining fleet members that trust common keys.

The format also does not define recovery after a failed key change or erasure
of retired keys from hardware. Document the trusted path and recovery behavior;
do not imply that a new key ID alone performs rotation or revocation.

## 7. Storage map and write protection

Map the flash as it actually exists on the device, including erase and program
units. For each region, decide who can read, erase or program it:

- Protect the loader, trust anchors and boot policy from the application and
  update path unless an explicitly trusted update mechanism owns them.
- Restrict candidate writes to locally authorized image destinations. Signed
  addresses do not authorize writes to loader, policy or recovery storage.
- Keep the signed manifest and destination association with the image whose
  eligibility they establish. Protect commit records against partial writes,
  replay and accidental erase.
- Place recovery so an application-sector erase cannot destroy the only
  trusted recovery path or its authorization state.
- Preserve excluded gaps and unrelated data when erase sectors span beyond a
  signed region. A logical address map is not enough; validate physical erase
  granularity and read-modify-write behavior.

An application that can rewrite the key authorizing its own replacement can
also remove the intended authorization boundary. Test write protection and
sector preservation on the actual device; source-level range checks do not
prove the hardware enforces them.

## 8. Installation, power loss, and trusted recovery

Do not make an update bootable until the complete signed manifest is present,
the destination is allowed, and the installed image has been verified. Save
the signed manifest with its destination before marking the image eligible.
Check the installed bytes again on every boot; an install-time check cannot
detect later changes.

Single-slot updates minimize storage, but a destructive write can destroy the
previous application. Dual-slot updates can preserve it while staging a
candidate, but require protected slot-selection and commit state, and both
slots must follow the same verification policy. An inactive slot is not safe
if an alternate boot path can select it without verification.

Distinguish these availability promises:

- **The previous image survives:** interruption leaves the old image intact
  and eligible.
- **The device can accept another authorized image:** the old image may be
  lost, but a trusted recovery path remains able to install a newly authorized
  image.

These are different guarantees. Record which one the product provides, the
failure points tested, and whether recovery preserves the same trust policy.
Recovery also depends on how another authorized image can reach the device;
the update method and its access assumptions belong in the design, not just
the test plan.

| Update path | Assumptions for recovery | Availability considerations |
| --- | --- | --- |
| Local USB update | Someone can physically reach the device, provide power and a working USB host, enter the recovery loader, and the trusted loader and its authorization state remain usable. | If those conditions hold, a lost or unusable application may not prevent installing another authorized image. This is recoverability, not preservation of the previous image; a damaged loader, inaccessible device or unavailable trust key can still prevent recovery. |
| OTA update | The device can still run a trusted update path, reach the service, authenticate the update and receive enough power and network service to complete recovery. | The device may be unreachable after a failed update. Consider keeping a previously working image in an untouched slot, if rollback policy still permits it, or providing an independent recovery path. Define how health checks, fallback and rollback policy interact. |

These are examples, not properties guaranteed by USB or OTA themselves. For
each product, state which assumptions are guaranteed in the field and which
failures require hands-on service or replacement. Test loss of power and
connectivity, rejected and interrupted updates, and an authorized image that
fails its application health check. A successful signature check proves
authorization and integrity, not that the new application will operate
correctly.

Inject power loss during erase, programming, manifest persistence, eligibility
changes and recovery. Confirm after each interruption that either the previous
image remains eligible or trusted recovery can accept another authorized
image. The [secure boot lifecycle](../reference/secure-boot-lifecycle.md)
describes the general stages; validate behavior on the actual storage and
board.

## 9. Rollback and policy freshness

Start by deciding whether an older, correctly signed application may run.
SUF2 signs `security_version` but does not enforce a minimum version. If
rollback must be prevented, store the accepted floor in protected monotonic
state and compare the signed value against it only after signature
verification. Advancing the floor is a separate durable operation that must be
coordinated with image commit:

- Advancing before the new image is durably eligible can make the old image
  unacceptable after a power failure.
- Advancing only after booting the new image leaves a window in which the old
  image may still be accepted.
- The commit/recovery state machine must define how to finish or safely recover
  each interrupted transition without booting below the enforced floor.

Apply the same freshness question to trust anchors, key mappings and
boot/recovery policy. An old but correctly signed policy update can restore a
retired key unless policy versions are also protected against rollback.

Do not treat signed metadata alone as rollback protection. See the
[specification's security-version field](../spec/suf2-specification.md#63-signed-security-version)
and [platform trust-chain requirements](../reference/trust-chain.md).

## 10. Firmware confidentiality

Follow the firmware from package to execution. SUF2 signatures provide
authorization, not confidentiality. Optional package encryption protects only
selected content in transit; it does not prevent an authorized recipient from
reading the package or protect plaintext after decryption.

The current demos store installed firmware as plaintext. If the requirement is
to protect the installed image from physical flash extraction, transit
encryption is not the control for that threat; evaluate MCU-backed flash
encryption or another protected storage design instead. If the requirement is
to protect packages while distributed or copied to a device, SUF2's optional
package encryption may help, subject to master-key management and the
specified usage limits.

For encrypted external memory, verify whether the exact MCU encrypts/decrypts
the selected flash interface transparently, supports XIP if required, and
protects the decryption key from the attacker in scope. Determine what happens
to boot when the key, flash or encryption engine is unavailable. Establish
that the verifier authenticates the image and hashes the same plaintext bytes
the processor will execute, and that those bytes cannot change between check
and handoff. Include receiver buffers, staging, caches/RAM, logs, service
tools, debug access, recovery and running memory: protecting the raw flash
alone does not hide plaintext exposed elsewhere.

## 11. Production acceptance and evidence

Before release, collect evidence for the exact chip and board revision and
production configuration. Record the test procedure, result and remaining
limitations. A successful build or host test does not establish hardware
behavior.

Per-unit, non-destructive acceptance should confirm that board identity,
provisioning profile and expected key operations match manufacturing records;
the final debug/lifecycle state should be checked after reset. Qualification
tests on designated units should establish that:

- Approved production firmware is accepted, while packages signed by the
  public development key and other untrusted packages are rejected on every
  update and recovery path.
- ROM programming, alternate boot and service interfaces enforce the claimed
  policy; blocking SWD alone is not sufficient evidence.
- Writes stay within authorized regions and preserve excluded bytes, including
  when physical erase units extend beyond the signed ranges.
- If encrypted external memory is used, a raw flash read does not reveal
  plaintext, tampered firmware is not executed after SUF2 verification, and
  debug/service paths do not expose plaintext or the decryption key beyond the
  stated policy. Do not assume the storage-encryption mode also authenticates
  ciphertext. Verify any device-binding claim by testing copied flash with a
  different device.
- Power loss during erase, programming, manifest/commit updates and
  provisioning leaves the old image eligible or a trusted recovery path
  available, according to the product's stated promise.
- If encrypted updates are enabled, a valid package follows the intended
  derivation path, invalid tags reject, and observed key exposure matches the
  product's claim about MCU RAM.
- Recovery preserves or erases firmware, credentials and customer data as the
  service policy states, and does not silently reopen debug or weaken trust.

Use designated units for destructive recovery, irreversible lifecycle
transitions and power-interruption tests. Repeat qualification after relevant
silicon, loader, provisioning-profile or factory-process changes. Keep records
free of secrets; retain firmware revisions, provisioning state, tool versions,
observed results and failure disposition. See
[support and validation](../project/support-and-validation.md) for the
project's implementation evidence, which is not product acceptance evidence.

The release decision should answer two separate questions: can an
unauthorized party read protected firmware through an exposed interface, and
can an unauthorized image execute? Evidence for one is not evidence for the
other.

# Build the firmware demos locally

Build an RP2040, RP2350, STM32H753, Black Pill or ESP32-S3 demo with your own
local test keys. Start with signing-only firmware, then optionally enable
encrypted updates. Building neither flashes hardware nor enables platform
security; it is not hardware validation or product qualification.

Published demos are signing-only, without AES master keys. Keep any locally
built key-bearing binary and generated secret headers private.
For product adaptations, see [boot-chain hardening](#7-plan-boot-chain-hardening).

## 1. Prepare the checkout and Python

These commands use a POSIX shell, such as Bash on Linux. Install:

- Git and CMake.
- Ninja (recommended) or Make.
- A host C/C++ toolchain.
- Python 3.10+ with pip and venv support.

RP2040, RP2350 and the STM32 boards also need an Arm embedded toolchain with
`arm-none-eabi-gcc` on `PATH`. ESP32-S3 tools are installed in the next step.
See the [firmware prerequisites](../../firmware/README.md#getting-the-libraries).

For a fresh checkout:

```sh
git clone https://github.com/djwinter29-oss/suf2.git
cd suf2
```

If you already have the repository, start in its root instead. Run all remaining
commands from there, in the same shell:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install cryptography
```

The build downloads only the pinned third-party sources each demo needs into
`firmware/lib/` (ignored by Git). Do not update them to their latest branches
as part of this walkthrough.

## 2. Prepare the target SDK and dependencies

The runner downloads pinned dependencies when missing. Prepare only your
target's additional tools:

| Target and board guide | Setup |
| --- | --- |
| [RP2040 / RP2350](../../firmware/boards/rp2/README.md) | pico-sdk and TinyUSB download automatically. RP2350 uses Arm, not RISC-V. |
| [NUCLEO-H753ZI](../../firmware/boards/stm32h7/README.md) | Automatic CMSIS/TinyUSB download; OpenOCD or another ST-LINK tool for initial programming. |
| [WeAct Black Pill V2, STM32F411CEU6](../../firmware/boards/blackpill/README.md) | Same dependencies/tools as H753; check the fitted part and V2 pinout. |
| [ESP32-S3](../../firmware/boards/esp32s3/README.md#1-build-the-two-images) | Install ESP-IDF. Use at least 4 MiB flash and PSRAM; check PSRAM mode and native USB wiring. |

The ESP32-S3 runner exports ESP-IDF for its own process. Board guides own
layout, output paths and installation details.

## 3. Select the target and generate signing keys

Choose all three target values from one row. `base` is the signed image base
in the target's address space. For ESP32-S3 it is the execution-window
address, not a physical partition offset; see section 5.

| `board` | `family` | `base` |
| --- | --- | --- |
| `rp2040` | `0xe48bff56` | `0x10011000` |
| `rp2350` | `0xe48bff59` | `0x10011000` |
| `stm32h753` | `0x6db66082` | `0x08040000` |
| `blackpill` | `0x6db66083` | `0x08040000` |
| `esp32s3` | `0xc47e5767` | `0x42000000` |

For example, select RP2040:

```sh
board=rp2040
family=0xe48bff56
base=0x10011000
product=SUF2LOCAL
keys="$HOME/.local/share/suf2/demo-keys"
tools/host/run_python.sh keygen --output "$keys" --signing-only
```

Use a fresh directory outside the repository, or skip `keygen` to reuse an
existing pair; it refuses overwrites. It creates `signing-private.pem` and
`signing-public.pem` with owner-only Unix permissions. These are local test
keys, not product credentials. Python and .NET provide equivalent
[key-generation commands](../../host/command-line-guide.md#generate-local-test-keys).

## 4. Build a signing-only loader and blink package

```sh
tools/firmware/build.sh "$board" --key "$keys/signing-private.pem" -- \
  "-DSUF2_TRUSTED_KEYS=1:$keys/signing-public.pem" \
  -DSUF2_DECRYPTION_KEYS= \
  "-DSUF2_PRODUCT_NAME=$product" "-DSUF2_FAMILY_ID=$family" \
  -DSUF2_PRODUCTION=OFF
```

Keep `-D` settings after `--`; they go to CMake for RP2/STM32 or `idf.py`
for ESP32-S3.

The empty `SUF2_DECRYPTION_KEYS` setting disables the development build's
public test master key. The loader trusts your public signing key under ID `1`;
the private key stays on the host and signs blink.
Product and family must match in the loader and package.
`SUF2_PRODUCTION=OFF` is intentional for local test keys; the production guard
does not enable hardware protection.

The runner builds both images and creates a signed, unencrypted
`build/<board>/blink.suf2`. Use the matching board guide for the initial loader
image; it is not the application package.

Each target has its own cache. Do not mix RP2040 and RP2350 build directories.
ESP32-S3 keeps separate `suf2-boot/` and `blink/` project caches under
`build/esp32s3/`. For custom boards or layouts, follow the board guide rather
than changing the target name alone.

## 5. Optional: build for encrypted updates

Skip this step if you only need signing. Otherwise, add a dedicated test master
key to the same directory; skip generation if that bundle already exists:

```sh
tools/host/run_python.sh keygen --output "$keys" --master-only
tools/firmware/build.sh "$board" --key "$keys/signing-private.pem" -- \
  "-DSUF2_TRUSTED_KEYS=1:$keys/signing-public.pem" \
  "-DSUF2_DECRYPTION_KEYS=1:$keys/master-key.pem" \
  "-DSUF2_PRODUCT_NAME=$product" "-DSUF2_FAMILY_ID=$family" \
  -DSUF2_PRODUCTION=OFF
```

The test-only master bundle is embedded in the RP2/STM32 loader or ESP32-S3
recovery app. **Keep the resulting binary and generated secret headers private.**
A published signing-only loader cannot receive this encrypted-update experiment.

Enabling decryption does not encrypt the automatically generated `blink.suf2`.
Create a separate signed and encrypted package:

```sh
tools/host/run_python.sh pack \
  --input "build/$board/blink/blink.bin" \
  --output "build/$board/blink-encrypted.suf2" \
  --key "$keys/signing-private.pem" --key-id 1 \
  --product "$product" --family "$family" --base "$base" \
  --encrypt all --master-key "$keys/master-key.pem" --master-key-id 1
```

Signing remains mandatory. The key IDs must match those provisioned in the
loader. Use a new output filename when repeating this command; existing
packages are never overwritten, and each new encryption run generates a fresh
salt. See the [CLI guide](../../host/command-line-guide.md#signing-keys-and-optional-transit-encryption)
for encryption modes and limits.

For ESP32-S3, `blink.bin` must be the complete ESP-IDF application BIN at
execution-window base `0x42000000`, **not** a physical partition offset, ELF
conversion or merged provisioning image. This is an experimental
native-container profile, not a flat-image conformance claim.

## 6. Install deliberately and check the demo

Building does not flash hardware. When you are ready, follow the
[RP2 installation steps](../../firmware/boards/rp2/README.md#2-install-the-bootloader),
[STM32H753 installation steps](../../firmware/boards/stm32h7/README.md#2-install-the-bootloader),
[Black Pill provisioning steps](../../firmware/boards/blackpill/README.md#provisioning-and-recovery)
or [ESP32-S3 installation steps](../../firmware/boards/esp32s3/README.md#2-install-the-bootloader-and-recovery-app)
to install your locally built loader/provisioning image, then copy your
`blink.suf2` or `blink-encrypted.suf2` to **SUF2BOOT**.

Install the matching local loader first: an existing release or public-demo
loader does not trust your newly generated signing key. Never flash the
ESP32-S3 blink project's generated bootloader; subsequent application updates
go through SUF2BOOT.

Use the board guide to check status files, LEDs and blink's `u` recovery command.
Record observations using the [manual bootloader checklist](../../firmware/README.md#manual-bootloader-validation)
and matching hardware test plan. A copied file or successful build is not
installation evidence. Optional transit encryption does not encrypt installed
flash.

## 7. Plan boot-chain hardening

Define the claim and attacker using
[platform security considerations](../security/platform-security-considerations.md),
then choose a target guide. These are proposed adaptations, not enabled demo
protections or qualification evidence.

| Target guide | Design direction |
| --- | --- |
| [RP2040 / Pico](secure-boot/rp2040.md) | No hardware secure boot, so the loader and root of trust can be replaced. Bound the claim or change hardware. |
| [RP2350 / Pico 2](secure-boot/rp2350.md) | OTP-anchored ROM authentication of the SUF2 loader. The demo doesn't use TrustZone. |
| [STM32H753 / NUCLEO-H753ZI](secure-boot/stm32h753.md) | RDP Level 1 plus WRP; address ECC recovery and bank swap. Level 2 is optional and irreversible. |
| [STM32F411 / Black Pill](secure-boot/stm32f411.md) | RDP Level 1 plus WRP and KEY recovery. Level 2 is optional and irreversible. |
| [ESP32-S3](secure-boot/esp32s3.md) | Secure Boot V2 for custom boot, recovery and application. |

STM32 uses flash protection, not ROM signature verification. Level 1 isn't permanent, and replacing the loader or key
at Level 1 means erasing and reprogramming each device. The STM32 guides therefore describe a per-device example, not a
fleet design, and a real product needs its own key management plan. Resolve each guide's integration gaps before
provisioning.

Follow the [provisioning safety gate](../security/platform-security-considerations.md#provisioning-safety-gate)
before any write and the [acceptance
criteria](../security/platform-security-considerations.md#11-production-acceptance-and-evidence)
for qualification. Build permission does not authorize flashing or locking.

Qualify C and [Rust integrations](../../firmware-rs/boards/README.md) independently.
The commands above build the C demos.

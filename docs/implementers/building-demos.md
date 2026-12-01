# Build the firmware demos locally

This walkthrough builds an RP2040, RP2350, STM32H753, Black Pill or ESP32-S3
demo with your own local test keys. Start with signing-only firmware, then
optionally enable encrypted updates. It does not provision hardware security
or establish hardware validation, conformance or product readiness.

Published firmware demos are signing-only: their loaders have no provisioned
AES master keys. A local loader with an embedded master key contains a secret;
do not publish that binary or its generated secret headers. Local compilation
does not prevent extraction from a device. Product key management and platform
protection remain separate responsibilities.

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
git submodule update --init firmware/lib/mbedtls
```

Keep the checked-in submodule revisions; do not update dependencies to their
latest branches as part of this walkthrough.

## 2. Install your board's SDK

Run only the block for your target.

### RP2040 or RP2350

```sh
git submodule update --init firmware/lib/pico-sdk
git -C firmware/lib/pico-sdk submodule update --init lib/tinyusb
```

The [RP2 guide](../../firmware/boards/rp2/README.md) lists the supported default
boards. RP2350 uses Arm, not RISC-V.

### STM32H753

```sh
git submodule update --init firmware/lib/tinyusb firmware/lib/CMSIS_5 \
  firmware/lib/cmsis_device_h7
```

The [STM32H7 guide](../../firmware/boards/stm32h7/README.md) targets the
NUCLEO-H753ZI. Programming the loader needs OpenOCD or another ST-LINK tool.

### WeAct Black Pill (STM32F411CEU6)

```sh
git submodule update --init firmware/lib/tinyusb firmware/lib/CMSIS_5 \
  firmware/lib/cmsis_device_f4
```

The [Black Pill guide](../../firmware/boards/blackpill/README.md) documents
the V2 pin mapping, flash layout and ST-LINK programming. Its hardware
behavior is not yet validated.

### ESP32-S3

```sh
git submodule update --init --recursive firmware/lib/esp-idf
git submodule update --init firmware/lib/tinyusb
firmware/lib/esp-idf/install.sh esp32s3
```

The build runner exports ESP-IDF for its own process; you do not need to source
its exporter manually. `IDF_PATH`, if set, selects another SDK installation.
Use a board with at least 4 MiB flash and PSRAM. Check PSRAM mode and native USB
wiring in the [ESP32-S3 guide](../../firmware/boards/esp32s3/README.md) before
installing firmware.

## 3. Select the target and generate signing keys

Choose all three target values from one row. Addresses below assume the
default demo flash layouts.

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

Use a fresh key directory outside the repository. If you already generated a
matching signing pair there, reuse it by skipping `keygen`; it refuses to
overwrite existing keys. The command creates `signing-private.pem` and
`signing-public.pem`, with owner-only Unix permissions. These are local test
credentials, not product keys. Python and .NET provide equivalent
[key-generation commands](../../host/command-line-guide.md#generate-local-test-keys).

## 4. Build a signing-only loader and blink package

```sh
tools/firmware/build.sh "$board" --key "$keys/signing-private.pem" -- \
  "-DSUF2_TRUSTED_KEYS=1:$keys/signing-public.pem" \
  -DSUF2_DECRYPTION_KEYS= \
  "-DSUF2_PRODUCT_NAME=$product" "-DSUF2_FAMILY_ID=$family" \
  -DSUF2_PRODUCTION=OFF
```

The `--` ends the options for `build.sh`. Arguments after it go to the
target's build configuration: CMake for RP2 and STM32, or `idf.py` for
ESP32-S3. Keep the `-D` settings after this separator.

The empty `SUF2_DECRYPTION_KEYS` setting disables the development build's
public test master key. The loader trusts your public signing key under ID `1`;
the private key stays on the host and signs blink.
The product and family are shared by the loader and package.
`SUF2_PRODUCTION=OFF` is intentional for this test-key workflow; enabling a
build guard would not establish a secure product.

The runner builds both loader and application. It automatically creates a
signed, unencrypted `build/<board>/blink.suf2`; no separate signing command is
needed. Initial provisioning images are:

| Target | Initial provisioning image |
| --- | --- |
| RP2040 | `build/rp2040/rp2040.uf2` |
| RP2350 | `build/rp2350/rp2350.uf2` |
| STM32H753 | `build/stm32h753/stm32h753.elf` |
| Black Pill | `build/blackpill/blackpill.bin` |
| ESP32-S3 | `build/esp32s3/esp32s3.bin` |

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

The master bundle is marked test-only. This rebuild embeds it in the RP2 or
STM32 loader or ESP32-S3 recovery app. **Keep the resulting provisioning image and generated
secret headers private.** The signing-only release loader cannot be used for
this encrypted-update experiment.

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

Use the board guide to check status files, LED behavior and blink's `u` command
for returning to update mode. This guide does not claim those checks have
passed; run them on the target hardware and record the results. For a wider
check, use the
[manual bootloader checklist](../../firmware/README.md#manual-bootloader-validation).
The demos do not provision OTP/eFuses, hardware secure boot or flash encryption;
optional transit encryption does not protect installed plaintext at rest.

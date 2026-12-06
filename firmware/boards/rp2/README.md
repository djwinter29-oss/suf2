# SUF2 on RP2040 and RP2350

Build an authenticated-update bootloader, install it through the chip's ROM
BOOTSEL drive, then drag a signed blink application onto **SUF2BOOT**.

This is a development demo of the SUF2 profile, not a production-ready
secure-boot solution. RP2040 has no hardware secure boot; this RP2350 demo
does not enable hardware secure boot or provision OTP. Protecting the loader
and its trusted keys is a separate platform responsibility. See the
[security limits](../../../README.md#building-on-this-for-a-product).

Test evidence and its limits: [support and
validation](../../../docs/project/support-and-validation.md#hardware-evidence).

For advisory boot-chain hardening, see the
[RP2040 recommendations](../../../docs/implementers/secure-boot/rp2040.md) and
[RP2350 recommendations](../../../docs/implementers/secure-boot/rp2350.md).
They are not enabled demo configurations or OTP provisioning recipes.

## 1. Build the two images

Install the [firmware prerequisites](../../README.md#getting-the-libraries),
including the Arm embedded toolchain, CMake, Python and `cryptography`.
Run the following from the repository root, choosing your chip:

```sh
# Raspberry Pi Pico / RP2040
tools/firmware/build.sh rp2040

# Raspberry Pi Pico 2 / RP2350 (Arm)
tools/firmware/build.sh rp2350
```

| Chip | Default board | Default flash | ROM BOOTSEL drive |
| --- | --- | --- | --- |
| RP2040 | Pico (`pico`) | 2 MiB | `RPI-RP2` |
| RP2350 | Pico 2 (`pico2`) | 4 MiB | `RP2350` |

Each build produces two deployable files:

| Image | RP2040 output | RP2350 output | Copy to |
| --- | --- | --- | --- |
| SUF2 bootloader | `build/rp2040/rp2040.uf2` | `build/rp2350/rp2350.uf2` | ROM BOOTSEL drive |
| Signed blink application | `build/rp2040/blink.suf2` | `build/rp2350/blink.suf2` | `SUF2BOOT` |

The default build trusts and signs with intentionally public development test
keys. They demonstrate the workflow only; never use them for a product.
ELF, BIN and linker-map intermediates remain in the build directory's
`suf2-boot/` and `blink/` subfolders.

## 2. Install the bootloader

1. Hold **BOOTSEL** while connecting the board by USB.
2. Copy the loader UF2 for your chip to its ROM drive from the table above.
3. On a board without a valid installed SUF2 application, the loader starts
   and exposes a new drive named **SUF2BOOT**.

The loader UF2 installs only the loader region; it does not erase an existing
SUF2 application or its metadata. If a valid application is already installed,
it may start immediately instead. Use blink's update command below to return
to SUF2BOOT.

## 3. Install and run blink

1. Copy your chip's `blink.suf2` to **SUF2BOOT**, not the ROM drive.
2. After authentication and installation succeed, the board reboots into blink.
3. On the default Pico/Pico 2 boards, the onboard LED blinks in the
   application; it stays off while SUF2BOOT is idle. The loader still uses
   LED signals while receiving a package or reporting a failure. Type `u` on
   blink's USB serial port or hold BOOTSEL for one second while blink is
   running to request SUF2BOOT. Release BOOTSEL when prompted; holding it
   through reset enters the chip's ROM downloader instead.

SUF2BOOT is a virtual update drive, not general-purpose file storage. The
`.suf2` file is a signed package: the loader extracts the application bytes,
stores authenticated metadata separately, and verifies the installed image
before booting it. Do not copy the intermediate BIN or ELF instead.

## Default flash segments

These are **demo implementation defaults**, not SUF2 wire-format requirements.
Offsets below are relative to the start of external flash; end offsets are
exclusive.

| Region | Flash start | Flash end | Reserved size | Contents |
| --- | --- | --- | --- | --- |
| SUF2 bootloader, both chips | `0x000000` | `0x010000` | 64 KiB | SDK startup, loader code and bundled trusted keys |
| META, both chips | `0x010000` | `0x011000` | 4 KiB | Retained signed manifest, installation journal and commit record |
| Blink/application slot, RP2040 | `0x011000` | `0x200000` | 1980 KiB | Installed application; unused slot space is not a second image |
| Blink/application slot, RP2350 | `0x011000` | `0x400000` | 4028 KiB | Installed application; unused slot space is not a second image |

The CPU's execute-in-place (XIP) flash window begins at `0x10000000`, so the
application is linked at **`0x10011000`** on both chips. The application vector
table is at `0x10011100` on RP2040 and `0x10011000` on RP2350. Blink is already
linked and packaged for these addresses; do not rebase it manually.

During flash erase or programming, XIP is unavailable. The loader runs its
flash routines from RAM, so account for interrupt behavior and the second
core when designing board-specific flash operations.

The slot size is not the accepted-image limit: `SUF2_MAX_IMAGE_SIZE` defaults
to **1 MiB**, subject to the available slot size, and the receiver also limits
package block count. The loader, META and application boundaries are derived
from `SUF2_LOADER_SIZE` and `SUF2_FLASH_SIZE` in
[suf2_rp2.cmake](suf2_rp2.cmake). Changing them requires rebuilding both loader
and application with matching settings; the table above no longer applies.

Updates stream directly into this single application slot, leaving the loader
region untouched. There is no A/B slot or previous-image rollback. An
interrupted copy can leave no bootable application: reconnect, let the loader
enter SUF2BOOT and copy the signed package again.

### Flash helper

[tools/firmware/flash.sh](../../../tools/firmware/flash.sh) waits for the drive
by its exact label and copies the file:

```sh
tools/firmware/flash.sh rp2040 --blink                  # loader by BOOTSEL drive, then blink
tools/firmware/flash.sh rp2350 --method swd --blink     # loader through a Debug Probe (OpenOCD)
tools/firmware/flash.sh rp2040 --method picotool        # loader with picotool
tools/firmware/flash.sh --app-only my_app.suf2          # app only, loader already running
tools/firmware/flash.sh rp2040 --blink --dry-run        # show the commands, write nothing
```

The first RP2 configure downloads and builds `picotool`, which the SDK needs to
make `.uf2` files, unless a suitable picotool 2.3 is already installed.

## If something goes wrong

- **Only the ROM drive appears:** install the correct loader UF2 for your chip.
- **Blink runs but SUF2BOOT is absent:** type `u` on blink's USB serial port or
  hold BOOTSEL for one second while blink is running, then release it when
  prompted. Holding BOOTSEL through reset or connection enters the chip's ROM
  downloader, not SUF2 update mode.
- **A package is rejected:** read `STATUS.TXT` for the last error and
  `INFO_SUF2.TXT` for the loader's product, family, application base and limits.
  Use the package from the matching chip build and signing configuration.
- **A copy was interrupted:** wait for SUF2BOOT to reappear, or reconnect the
  board, then copy the complete package again.
- **An old build cache is rejected:** rerun the selected build with `--clean`,
  for example `tools/firmware/build.sh rp2040 --clean`. This deletes that
  chip's build directory.

## Keys, product name and family

Development builds trust `secret/signing-public.pem` by default, matching the
published signing private key used by the build script. These public test
credentials are intentionally disclosed and are not suitable for products.

| CMake option | Default | Meaning |
| --- | --- | --- |
| `SUF2_TRUSTED_KEYS` | `1:secret/signing-public.pem` | Exactly one `ID:PATH` entry: a nonzero signing-key ID and a PEM public key or certificate |
| `SUF2_DECRYPTION_KEYS` | `1:secret/master-key.pem` | At most one `ID:PATH` master-key bundle; an explicit empty value provisions none |
| `SUF2_PRODUCT_NAME` | `SUF2RP2040` / `SUF2RP2350` | 1 to 12 printable ASCII characters; must match the packer's product name |
| `SUF2_FAMILY_ID` | `0xe48bff56` / `0xe48bff59` | UF2 family ID the loader accepts |
| `SUF2_MAX_IMAGE_SIZE` | `0x100000` | largest image; sizes the RAM tables (capped to the slot) |
| `SUF2_SIGNING_KEY` | unset | private key used to pack the example app at build time |
| `SUF2_PRODUCTION` | `OFF` | refuse test keys and the default product name |
| `SUF2_LOADER_SIZE` | `0x10000` | flash reserved for the loader |
| `SUF2_FLASH_SIZE` | 2 MB / 4 MB | flash size of your board |
| `SUF2_USB_VID`, `SUF2_USB_PID` | `0x1209`, `0x0001` | the pid.codes test IDs; use your own for products |

With `SUF2_PRODUCTION=ON` the build stops if a key comes from `secret`, `tools/keys` or legacy `host/shared`,
if a certificate says "TEST ONLY", if the product name is the default, or if
`SUF2_SIGNING_KEY` is set. Sign releases offline with the host tools.

CMake invokes the internal helpers in [boards/cmake/](../cmake/):
`suf2_keys_header.py` generates the signing-key table or a separate owner-only
master-key header according to the requested key type. Signing private keys are
never compiled into the loader. The RP2 loader reserves
4 KiB of stack for the verification/decryption paths and retains its 64 KiB flash region.
RP2 rejects multi-key configurations during configure. Example app packaging
uses the configured signing-key ID, not a separate hardcoded selection.

For example, select decryption keys with:

```sh
tools/firmware/build.sh rp2040 -- -DSUF2_DECRYPTION_KEYS=1:/protected/device-master-key.pem
```

The other boards use the same option names. Use the Python or .NET CLI's [keygen
command](../../../host/command-line-guide.md#generate-local-test-keys)
to generate local test keys. Its master bundles are marked test-only. Production defaults
never pick up test AES keys. Generated headers and loader/recovery binaries with
AES keys contain secrets: do not commit or publish them. CI published artifacts
explicitly use `-DSUF2_DECRYPTION_KEYS=`. Embedded AES keys require platform readout
and debug protection; this demo does not provision those protections.

## What the loader does

At reset:

1. If an app asked for update mode (a one-shot flag in watchdog scratch
   registers), go to update mode.
2. If META holds a journal but no commit, the copy finished but the commit
   record was not written. Verify the application again and commit.
3. If META holds a committed install, authenticate the retained manifest and
   hash the installed application before jumping to it.
4. Otherwise go to update mode.

In update mode it is a USB drive. Each written sector goes to the SUF2
block-processing API. An image block is decrypted if needed and programmed into
the application slot immediately. The first image write invalidates META;
sector updates preserve bytes outside the supplied range. When the last block
arrives the loader:

1. verifies the manifest signature, exact block coverage and every region digest against flash;
2. hashes the installed regions again using the authenticated manifest views,
   then writes its manifest journal;
3. writes the commit record and reboots.

A power cut during reception leaves a partial application and no commit, so
the loader stays in update mode and you copy the file again. A cut after the
journal is finished on the next boot. The loader itself is never written.

The RP2 [flash store](suf2-boot/src/storage/flash_store.c) owns hardware
writes, the retained-manifest journal and commit flow. It has one streaming
destination and no generic storage callbacks or alternative copy-install path.
[msc.c](suf2-boot/src/usb/msc.c) supplies TinyUSB callbacks and
forwards writes to [suf2_disk_port.c](suf2-boot/src/port/suf2_disk_port.c),
which assembles partial writes and routes complete sectors to the demo receiver.
The ESP32-S3 recovery application has its own
[write port](../esp32s3/suf2-boot/src/port/suf2_disk_port.c).
[suf2_disk.c](../../suf2/src/suf2_disk.c) only renders the volume.
Board-specific USB descriptors,
boot-vector checks, update-request handling and the main loop stay in RP2.

Validate these adapters and the private receiver/store manually on the board,
including interrupted writes and recovery; see
[manual bootloader validation](../../README.md#manual-bootloader-validation).

## Writing your own application

In your CMake project, after `suf2_rp2.cmake` is included:

```cmake
add_executable(my_app main.c)
target_link_libraries(my_app PRIVATE pico_stdlib)
suf2_rp2_add_app(my_app)
```

`suf2_rp2_add_app` links the app to the application slot and makes the generated
`suf2_board_config.h` available. Its shared layout and update-request definitions
come from the board-level
[configuration template](suf2_board_config.h.in).
Reboot-to-update behavior is application-specific: the
[blink example](blink/blink.c) writes the one-shot watchdog request
and reboots directly when the user types `u`. No application helper code is
injected by the build function.
`suf2_rp2_add_app` also packs the app at build time when `SUF2_SIGNING_KEY` is set,
writing `<target>.suf2` at the build root. Both board integrations use the
[Python host packer](../../../host/python/README.md) directly from the source tree;
no separate packer installation is needed. Signing keys must be unencrypted
PKCS#8 P-256 PEM files, as required by that CLI.
To pack by hand, use the same product name, family ID and signing-key ID with the
dashboard or the Python CLI:

```sh
tools/host/run_python.sh pack --input my_app.bin --base 0x10011000 \
    --output my_app.suf2 --key release-private.pem --key-id 1 \
    --product SUF2RP2040 --family 0xe48bff56 --creator suf2-firmware
```

On RP2040 the slot starts with the app's 256-byte boot2 copy, and the
vector table is at `0x10011100`. On RP2350 the vector table is at the start
of the slot.

## Custom builds and source guide

For direct CMake use:

```sh
cmake -S firmware/boards/rp2 -B build/rp2040 -G Ninja -DSUF2_BOARD=rp2040
cmake --build build/rp2040
```

For RP2350, use `SUF2_BOARD=rp2350` and a separate `build/rp2350` directory.
RP2350 RISC-V is not supported. For another board, set `PICO_BOARD` and, if
needed, `SUF2_FLASH_SIZE`; the board must match the selected chip. The build
script accepts CMake settings after `--`.

After configuration, build just the loader with `--target suf2_loader` or
just the example with `--target blink`. An empty `SUF2_SIGNING_KEY`, or the
build script's `--no-sign`, skips application packaging; it does not permit
unsigned installation.

- [Bootloader guide](suf2-boot/README.md): main flow, USB, update, storage and
  crypto/key adapter source layout.
- [Blink guide](blink/README.md): example application and update request.
- [Manual hardware validation checklist](../../README.md#manual-bootloader-validation).
- [Pico/Pico 2 hardware test plan](../../../docs/tests/rp2-hardware-test-plan.md):
  repeat signed-only and encrypted recovery checks on both boards.
- [Board configuration template](suf2_board_config.h.in): generated settings
  shared by the loader and application.

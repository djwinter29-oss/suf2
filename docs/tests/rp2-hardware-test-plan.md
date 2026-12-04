# Pico and Pico 2 hardware test plan

## Purpose and scope

Test signed-only and fully encrypted SUF2 package installation and BOOTSEL
recovery on both the Raspberry Pi Pico (RP2040) and Pico 2 (RP2350). Their
blink application uses the same one-second BOOTSEL hold-and-release behavior.
This plan does not establish full conformance, product readiness, security
assurance, or general hardware validation.

The released demo loaders contain no AES master key and support signed-only
packages. The encrypted case requires a matching local development loader
built with a test master key; it does not apply to a released loader. The
published development keys are public test fixtures and provide no product
trust or confidentiality.

## Target and USB setup

| Target | ROM loader drive | LED behavior | Button behavior |
| --- | --- | --- | --- |
| Pico / RP2040 | `RPI-RP2` | Onboard LED blinks in blink; off in idle SUF2BOOT. Loader signals receiving/failure. | Hold BOOTSEL for one second while blink runs; release when prompted. Holding it through reset or connection enters ROM BOOTSEL. |
| Pico 2 / RP2350 | `RP2350` | Onboard LED blinks in blink; off in idle SUF2BOOT. Loader signals receiving/failure. | Same as Pico: hold for one second, then release when prompted. |

One data-capable USB cable from the board to the host is sufficient; it also
powers the board. Use that same connector for BOOTSEL provisioning, application
USB serial, and SUF2BOOT in their respective modes. No separate UART or
debugger connection is required. You will need physical access to BOOTSEL.
Record the board revision, USB IDs, drive label and mount state.

## Build matching local test images

Run the commands from the repository root. Test `rp2040` and `rp2350`
separately, using a separate build directory for each. Set `family` and
`base` from the target table in the
[developer build guide](../implementers/building-demos.md#3-select-the-target-and-generate-signing-keys).
Keep these values and the product identical between loader and packages:

```sh
board=rp2040
family=...   # from the target table
base=...     # from the target table
product=SUF2LOCAL

tools/firmware/build.sh "$board" --key secret/signing-private.pem -- \
  "-DSUF2_TRUSTED_KEYS=1:$PWD/secret/signing-public.pem" \
  "-DSUF2_DECRYPTION_KEYS=1:$PWD/secret/master-key.pem" \
  "-DSUF2_PRODUCT_NAME=$product" "-DSUF2_FAMILY_ID=$family" \
  -DSUF2_PRODUCTION=OFF
```

Change `board`, `family` and `base` together for Pico 2 using the linked
table. The build creates `build/$board/blink.suf2` and a local loader with the
matching development signing and decryption keys.

Create the fully encrypted package from the same application BIN:

```sh
tools/host/run_python.sh pack \
  --input "build/$board/blink/blink.bin" \
  --output "build/$board/blink-encrypted.suf2" \
  --key secret/signing-private.pem --key-id 1 \
  --product "$product" --family "$family" --base "$base" \
  --encrypt all --master-key secret/master-key.pem --master-key-id 1
```

`--encrypt all` encrypts manifest and image content; signing remains
mandatory. Never publish a loader containing an AES key.

## Test procedure

### Provision once per target

1. Hold BOOTSEL while connecting the board so its ROM drive appears.
2. Build the matching local loader and both packages as described above.
3. If the matching loader is not installed, run:

   ```sh
   tools/firmware/flash.sh "$board"
   ```

   This copies the target's loader UF2 to `RPI-RP2` or `RP2350`. Wait for
   **SUF2BOOT** to appear. Do not reflash between the two package cases.
4. Record the initial `lsusb` and `lsblk` output.

### Run both package cases

Run with `build/$board/blink.suf2`, then repeat with
`build/$board/blink-encrypted.suf2`:

1. Record the package name and SHA-256. Copy it to the root of SUF2BOOT, for
   example:

   ```sh
   tools/firmware/flash.sh "$board" --app-only "build/$board/blink.suf2"
   ```

2. Confirm blink starts and the onboard LED flashes. Confirm SUF2BOOT
   disappears while the application runs. Record `lsusb`, `lsblk` and any
   USB-serial output.
3. Hold BOOTSEL for at least one second. When blink prompts, release BOOTSEL.
   The application should request SUF2 update mode and reset into recovery.
   Do not hold BOOTSEL through reset; that selects the chip's ROM downloader.
4. Confirm the SUF2BOOT drive returns and is mountable. Record USB and
   console observations.
5. Mark the case **Pass** only if installation, LED activity, drive
   disappearance and BOOTSEL recovery all succeed.

Use the matching package and loader for each chip. A Pico result does not
confirm Pico 2 behavior or vice versa.

## Failure, storage and interruption cases

These cases are additional to the signed-only and encrypted happy paths above
and are not included in their **Confirmed** result. An update may overwrite
the application slot before it is committed; do not expect atomic rollback of
the previous app. The bootloader must remain available and return the board
to SUF2BOOT if the candidate is incomplete. Run only on an explicitly
authorized development board with a known recovery path and reinstallable
test images. Never use a product or sole-copy device, and do not interrupt
loader provisioning or security provisioning.

| Case | Procedure | Required observation |
| --- | --- | --- |
| Invalid signature | Change one signed application byte in a copy of a valid package without resigning, then copy the altered package to SUF2BOOT. | Reject the package, do not boot the altered image, and retain access to recovery. Record status/console output and compare affected flash where readback is available. Reinstall the untouched package afterward. |
| Invalid encrypted tag | In a valid `firmware`-encrypted package, change the GCM tag on the first encrypted image block without changing its ciphertext. | Reject before image staging begins; preserve the installed image and metadata, and retain access to recovery. Record status/console output and flash readback where available. |
| B39: partial flash writes | Use one valid candidate with two non-overlapping UF2 image blocks targeting different partial ranges of the same erase sector. Receive the first block, then a block whose new value requires a 0-to-1 transition from the pre-update flash contents. | Preserve the first block and every byte outside the update. Record flash readback; a successful boot alone is insufficient. |
| B40: excluded sector tail | Install a signed region ending partway through an erase sector containing known bytes beyond the region. | Preserve every excluded byte or reject before destructive writes. Record before/after contents. |
| B41: full-map preflight | Use a correctly signed candidate with an in-range first region and a later region extending beyond the application slot. | Reject before invalidating metadata or changing application bytes. Record flash/metadata readback where available. |
| Interrupted app write | Interrupt board power while the loader is installing an authenticated candidate, then restore power. | The bootloader remains available, refuses to boot an incomplete app, and presents SUF2BOOT. Re-copying the complete valid package restores a bootable app; the previous app need not survive. |
| Pending commit replay | Interrupt after image programming but before the journal/commit sequence has completed. | Recovery follows the target's journal rules, revalidates installed bytes before committing, and never boots an unverified image. Record the observed state; mark **Not run** if the interruption point is unknown. |

Use controlled power interruption only with a documented recovery path.
Record the exact board, package, interruption point and recovery result. If
the target's authorized range cannot represent a case, mark it **N/A** with
the reason rather than substituting a different case.

## Record template

Create a dated record in [records/](records/) named
`YYYY-MM-DD-rp2-update-hardware.md`. Include board model/revision, target,
tested commit and working-tree state, whether the loader was provisioned during
the run, host/tool versions, exact commands, build configuration, package
hashes, USB observations, and the tester's LED and BOOTSEL observations.
Record target stack/heap measurements at maximum supported reception load, or
mark them **Not run**. Do not include private or master-key contents.

| Target | Package | LED blinks | SUF2BOOT disappears in app | BOOTSEL returns to SUF2BOOT | Result |
| --- | --- | --- | --- | --- | --- |
| Pico / RP2040 | Signed-only | Not run | Not run | Not run | Not run |
| Pico / RP2040 | Encrypted (`all`) | Not run | Not run | Not run | Not run |
| Pico 2 / RP2350 | Signed-only | Not run | Not run | Not run | Not run |
| Pico 2 / RP2350 | Encrypted (`all`) | Not run | Not run | Not run | Not run |

Record the failure, storage and interruption cases above separately. They
remain **Not run** until executed and are not implied by the happy-path rows.

Only mark a target/package case **Confirmed** after all observations have
been made on that exact board.

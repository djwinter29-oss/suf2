# STM32 board hardware test plan

## Purpose and scope

Test signed-only and fully encrypted SUF2 package installation and user-button
recovery on the WeAct Black Pill V2 (STM32F411CEU6) and NUCLEO-H753ZI
(STM32H753). This is manual demo testing, not full conformance, product
qualification, security assurance, or general hardware validation.

Released demo loaders contain no AES master key and support signed-only
packages. The encrypted case requires a matching local development loader
built with a test master key; it does not apply to a released loader. The
published development keys are public test fixtures and provide no product
trust or confidentiality.

## Target connections and buttons

| Target | Provisioning/debug and console | SUF2BOOT USB | LED | User-button recovery |
| --- | --- | --- | --- | --- |
| Black Pill V2 / STM32F411CEU6 | ST-LINK/SWD for programming; optional USB-UART on USART2 PA2/PA3 for logs | USB OTG FS | PC13 | Press and hold KEY (PA0) for at least the 30 ms debounce while blink runs; keep it pressed until SUF2BOOT appears. BOOT0 is separate ROM recovery. |
| NUCLEO-H753ZI / STM32H753 | ST-LINK USB CN1; its virtual COM port provides logs | User USB CN13 | Yellow LED LD2 | Press and hold blue user button B1 while blink runs; keep it pressed until SUF2BOOT appears. For reset-held entry, hold B1, press and release B2, then keep B1 held briefly. |

Record the exact board revision, ST-LINK/serial path, USB IDs and mount
state. The ST-LINK/debug connection is not the SUF2BOOT drive. Follow each
[board guide](../../firmware/boards/) for connector and power details; avoid
powering a board from multiple sources unless that board/probe setup supports
it.

## Build matching local test images

Run the commands from the repository root. Test `blackpill` and `stm32h753`
separately, using a separate build directory for each. Set `family` and
`base` from the target table in the
[developer build guide](../implementers/building-demos.md#3-select-the-target-and-generate-signing-keys).
Keep these values and the product identical between loader and packages:

```sh
board=blackpill
family=...   # from the target table
base=...     # from the target table
product=SUF2LOCAL

tools/firmware/build.sh "$board" --key secret/signing-private.pem -- \
  "-DSUF2_TRUSTED_KEYS=1:$PWD/secret/signing-public.pem" \
  "-DSUF2_DECRYPTION_KEYS=1:$PWD/secret/master-key.pem" \
  "-DSUF2_PRODUCT_NAME=$product" "-DSUF2_FAMILY_ID=$family" \
  -DSUF2_PRODUCTION=OFF
```

Change `board`, `family` and `base` together for NUCLEO-H753ZI using the
linked table. The build creates `build/$board/blink.suf2` and a local loader
with matching development signing and decryption keys.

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

1. Connect the target's ST-LINK and SUF2BOOT USB interfaces. Connect the
   optional Black Pill USB-UART adapter if console logs are required.
2. Build the matching local loader and both packages.
3. If the matching loader is not installed, run:

   ```sh
   tools/firmware/flash.sh "$board"
   ```

   This programs the loader through ST-LINK. Review the board guide first.
   The helper does not set option bytes or irreversible protection settings.
4. Wait for **SUF2BOOT**, mount it, and record `lsusb` and `lsblk`. If an
   installed application boots instead, use that target's button path to
   return to SUF2BOOT.

Do not reflash the loader between the signed-only and encrypted cases. The
same local loader must trust the matching signing key and contain the
matching master key for the encrypted case.

### Run both package cases

Run with `build/$board/blink.suf2`, then repeat with
`build/$board/blink-encrypted.suf2`:

1. Record the package name and SHA-256. Copy it to the root of SUF2BOOT, for
   example:

   ```sh
   tools/firmware/flash.sh "$board" --app-only "build/$board/blink.suf2"
   ```

2. Confirm blink starts and the board-specific LED flashes. Confirm SUF2BOOT
   disappears while the application runs. Record `lsusb`, `lsblk`, and
   available UART/VCP output.
3. Trigger recovery with the target-specific user button in the table above.
   Do not use BOOT0 as a substitute for the Black Pill KEY button.
4. Confirm SUF2BOOT returns and is mountable. Record USB, console and
   recovery-status observations.
5. Mark the case **Pass** only if installation, LED activity, drive
   disappearance and user-button recovery all succeed.

Check `STATUS.TXT` and console output if a package is rejected or the drive
does not return. Keep the two target results separate; testing one STM32 board
does not confirm the other.

## Record template

Create a dated record in [records/](records/) named
`YYYY-MM-DD-stm32-update-hardware.md`. Include board model/revision, target,
whether the loader was provisioned during the run, host/tool versions,
build configuration, ST-LINK/USB/console connections, package hashes, and the
tester's LED and button observations. Do not include private or master-key
contents.

| Target | Package | LED blinks | SUF2BOOT disappears in app | User button returns to SUF2BOOT | Result |
| --- | --- | --- | --- | --- | --- |
| Black Pill V2 | Signed-only | Not run | Not run | Not run | Not run |
| Black Pill V2 | Encrypted (`all`) | Not run | Not run | Not run | Not run |
| NUCLEO-H753ZI | Signed-only | Not run | Not run | Not run | Not run |
| NUCLEO-H753ZI | Encrypted (`all`) | Not run | Not run | Not run | Not run |

Only mark a target/package case **Confirmed** after all observations have
been made on that exact board.

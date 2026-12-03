# ESP32-S3 USB update and recovery record: 2026-12-03

## Result and provenance

**Overall result: Confirmed for this one-board manual run.** Both the
signed-only and fully encrypted package cases installed, blinked, removed the
recovery drive while the application ran, and returned to SUF2BOOT after BOOT.
This is limited evidence for one development board, not general hardware
qualification or a conformance claim.

- Test procedure: [ESP32-S3 hardware test plan](../esp32s3-hardware-test-plan.md).
- Board target: ESP32-S3 N16R8 development board; manufacturer and exact
  carrier-board model not recorded.
- Host: Linux ARM64 (`aarch64`), Python 3.13.5.
- ESP-IDF: v5.5.6.
- Repository revision: `cf3b407282467ac9a4e2567cda62c763abab9134`;
  worktree modified.
- Two USB connections were present at the initial observation:
  - USB-UART adapter: QinHeng `1a86:55d3`.
  - ESP32 native USB connection: Espressif USB JTAG/serial `303a:1001`.
- Both USB connections remained attached during both package cases.
- The board already exposed SUF2BOOT before testing. The loader was not
  reflashed during this run; the local provisioning image was rebuilt, but its
  hash below does not establish that it is the image installed on the board.
- The encrypted case used a local development loader provisioned with the
  matching public test master key. Released demo loaders contain no AES master
  key and support signed-only packages, not encrypted packages; this record
  does not test the released loader.
- Initial state for package testing: `SUF2BOOT` mounted as a FAT drive and
  listed as `1209:0001`.
- Hardware-tested source: revision `cf3b407282467ac9a4e2567cda62c763abab9134`
  plus the uncommitted blink BOOT-release change; worktree modified.

## Case results

| Case | App starts and LED blinks | Drive absent in app | BOOT returns to `SUF2BOOT` | Result |
| --- | --- | --- | --- | --- |
| Signed-only | Pass: user observed LED blinking | Pass: `lsusb`/`lsblk` no longer listed the recovery drive | Pass: user observed return; host confirmed `1209:0001` and `SUF2BOOT` | **Pass** |
| Encrypted (`--encrypt all`, `secret/master-key.pem`, ID 1) | Pass: user observed LED blinking | Pass: after installation, `lsusb`/`lsblk` no longer listed the recovery drive | Pass: user observed return; host confirmed `1209:0001` and `SUF2BOOT` | **Pass** |

The board build cache lists `SUF2_DECRYPTION_KEYS=1:secret/master-key.pem`,
and the signing-only and encrypted packages were built and accepted by the
portable native verifier. Those checks are preflight evidence; the separate
hardware observations above establish the limited device behavior recorded
for this run.

## Host-side preflight

Commands run from the repository root:

```sh
tools/firmware/build.sh esp32s3
tools/host/run_python.sh pack \
  --input build/esp32s3/blink/blink.bin \
  --output build/esp32s3/blink-encrypted.suf2 \
  --key secret/signing-private.pem --key-id 1 \
  --product SUF2ESP32S3 --family 0xc47e5767 --base 0x42000000 \
  --encrypt all --master-key secret/master-key.pem --master-key-id 1
python3 tests/firmware/verify-build.py --build-dir build/esp32s3 \
  --board esp32s3 --verifier build/tests-firmware/native/suf2_verify_package \
  --public-key secret/signing-public.pem
```

The signing-only package passed `verify-build.py` and the native verifier at
`0x42000000`. The encrypted package was accepted by the native verifier with
the matching signing key and master-key ID. Its master key was decoded locally
for the verifier in a temporary directory, which was removed after the check.
The ESP32-S3 bootloader and blink projects rebuilt successfully. The loader
image below is only a local artifact; it was not flashed as part of this test.

Packages were installed through the existing SUF2BOOT drive with:

```sh
tools/firmware/flash.sh esp32s3 --app-only build/esp32s3/blink.suf2
tools/firmware/flash.sh esp32s3 --app-only build/esp32s3/blink-encrypted.suf2
```

In application mode, the host listed the QinHeng UART adapter but no
`SUF2BOOT` mass-storage device. For each case, the user confirmed visible LED
blinking and that holding BOOT for at least one second and releasing it
returned the board to recovery. The host then observed `1209:0001` and a
`SUF2BOOT` FAT device. The device was left in recovery mode; its drive is
currently enumerated but unmounted.

| Artifact | SHA-256 |
| --- | --- |
| `build/esp32s3/esp32s3.bin` | `afd31575d6af420e616bdd02dd95462f58af11beacbd88a42e19d63d07bb7f7c` |
| `build/esp32s3/blink/blink.bin` | `bb913180170028e1f2f83a72e9c806276d99061e4735a00aed218c4ee01afa00` |
| `build/esp32s3/blink.suf2` | `288920807435aa7a0c0431a37f543bdc75df2205e03e6e7a29f3bdb6c5193016` |
| `build/esp32s3/blink-encrypted.suf2` | `9ea0b98c1dd9f71ab2ebb3b0a65d3f0b8c653d7faededd7753581e4edf38ac9f` |
| `firmware/boards/esp32s3/blink/main/blink.c` | `35db30568d72779baea8df9da9514561a9edd962deec254bb301123bbd6e60e4` |

## Scope and remaining checks

The carrier-board manufacturer/model and UART transcript were not captured.
The test did not reflash the loader, exercise UART `u`, interrupt installation,
test power-loss recovery, or verify other boards/configurations. Those remain
unverified. Do not generalize this result to product readiness, security
assurance, or encrypted conformance.

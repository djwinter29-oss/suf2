# Signed demo firmware

This guide explains how the release workflow packages the board demos. These
are signing-only demo artifacts, not product firmware. For the routine tagged
release process, see the [release guide](./releasing.md).

## Release workflow

The [firmware packaging workflow](../../.github/workflows/release-firmware.yml)
builds RP2040, RP2350, STM32H753, Black Pill and ESP32-S3 demos after host and
firmware validation. Its jobs use the `firmware-release` environment.

## What CI and release runs produce

PR validation builds with public development fixtures and retains its
`suf2-dev-*` artifacts for 14 days. It does not access the release environment
or signing secret. Release rehearsals create archives signed with the
protected release key and keep them as workflow artifacts without publishing.
Pushed release tags attach those archives to the GitHub Release permanently.

## Signing key handling

The release key signs the demo artifacts. Compilation receives only the
public key and demo build settings.

- **Required secret:** `SUF2_RELEASE_SIGNING_KEY_PEM` must contain an
  unencrypted P-256 private PEM key distinct from the published development
  key. A missing, invalid or published development key fails packaging; there
  is no fallback.
- **Workflow handoff:** Because the workflow is reusable, the
  [release workflow](../../.github/workflows/release.yml) must pass this secret
  by name even though it exists only in the environment. An unpassed
  environment secret resolves to an empty string.
- **Signing steps:** OpenSSL derives the public key without writing the private
  key to disk. The host CLI reads the private key from an owner-only temporary
  file created for signing; temporary-directory cleanup removes it on success
  or failure. The secret is removed from the environment before launching the
  CLI.
- **Compilation:** The build receives the public key, signing-key ID `1` and
  product name `SUF2RELDEMO`, with `SUF2_PRODUCTION=ON` and empty
  `SUF2_DECRYPTION_KEYS`. The production option enforces build-time key/product
  guards; it does not establish product readiness or provision hardware
  security.

## Package process

The firmware release helper calls `python -m suf2 pack` from the Python host
project to sign the complete application BIN with the generated board
configuration, then runs the existing `verify-build.py` loader-layout and
native package-verification checks. Python's standard archive and SHA-256
libraries create the release archives and checksums; the helper does not
implement a separate SUF2 encoder or signer. A failed check blocks packaging
and release publication.

## Archive contents

Each board archive contains its provisioning image, `blink.suf2`, public key,
demo instructions and project/dependency license texts. It contains no AES
master keys, private signing keys, application-project bootloader or ELF files.

The ESP32-S3 demo signs at execution base `0x42000000`; its merged provisioning
BIN is separate from the signed application package.

## Demo limitations

Release demos are not production-ready, independently security-reviewed or
fully hardware-validated. See [hardware evidence](../project/support-and-validation.md#hardware-evidence)
and the [STM32H7 guide](../../firmware/boards/stm32h7/README.md) and
[Black Pill guide](../../firmware/boards/blackpill/README.md) for limitations.

- **STM32H753:** The archive provides `stm32h753.bin` for manual ST-LINK/SWD
  provisioning at `0x08000000`. The debug port remains open and option-byte
  protections are not configured.
- **Black Pill:** The archive provides `blackpill.bin` for manual ST-LINK/SWD
  provisioning at `0x08000000`, with BOOT0 available for ROM recovery.

These demos do not trust the dashboard's public development signing key. Users
can copy the supplied blink update, but must rebuild with their own public key
to package and install their own firmware. Rotating the release signing secret
changes trust for newly built loaders; earlier loaders need reprovisioning to
accept that key.

## Build a product loader

Each product must still build its own loader from the release tag. For example,
an RP2350 product can use:

```sh
tools/firmware/build.sh --no-sign rp2350 -- \
  -DSUF2_PRODUCTION=ON \
  -DSUF2_TRUSTED_KEYS=1:/path/to/your-public.pem \
  -DSUF2_PRODUCT_NAME=MYPRODUCT
```

Replace `MYPRODUCT` with your product name (up to 12 characters).
See the [library build configuration](../../firmware/suf2/README.md#build-configuration-and-compatibility)
and [board guides](../../firmware/README.md#board-demos) for build options.

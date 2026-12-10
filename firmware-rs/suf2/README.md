# suf2

SUF2 is an authenticated firmware-update format based on UF2.

`suf2` helps a bootloader check that a firmware update was signed by an
authorized key and that the installed bytes match the signed image.
It is a portable Rust firmware authentication library: `no_std`, no heap
allocation and no dependencies.

Use it when building a SUF2-aware updater. You supply the crypto backend,
key access and board integration; the library handles SUF2 block processing,
manifest verification and region hashing. It also includes a virtual FAT16
drive for file-copy updates.

Ordinary UF2 packages are not supported.
It is not a complete bootloader and does not protect the platform's boot chain.

## Use

Add the crate to your application:

```toml
[dependencies]
suf2 = "0.1.0"
```

Implement
[`CryptoPort`](https://docs.rs/suf2/latest/suf2/port/crypto/trait.CryptoPort.html)
and [`KeyPort`](https://docs.rs/suf2/latest/suf2/port/key/trait.KeyPort.html)
with an established cryptographic library or a compatible platform service.
The example below assumes you have implemented those ports and assembled the
manifest from incoming blocks. It verifies the manifest against your board's
policy, requiring a matching family and product and using the library's
region-count limit. For the collection code, see the linked RP2 demo below.

```rust
use suf2::{
    manifest::{self, ManifestError, ManifestPolicy, VerifiedManifest},
    CryptoPort, KeyPort, MAX_REGIONS, PRODUCT_NAME_SIZE,
};

fn verify_manifest<'a, C: CryptoPort, K: KeyPort>(
    crypto: &C,
    keys: &K,
    bytes: &'a [u8],
    family_id: u32,
    product_name: &[u8; PRODUCT_NAME_SIZE],
) -> Result<VerifiedManifest<'a>, ManifestError> {
    let policy = ManifestPolicy {
        family_id,
        max_regions: MAX_REGIONS as u32,
        product_name: Some(product_name),
        min_security_version: None,
    };
    manifest::verify(crypto, keys, bytes, &policy)
}
```

The family and zero-padded product name must come from trusted local
configuration, not the incoming package. Key authorization comes from
`KeyPort`. Verification errors are returned to the caller; they must prevent
acceptance of the update.

The returned
[`VerifiedManifest`](https://docs.rs/suf2/latest/suf2/manifest/struct.VerifiedManifest.html)
lets you read each region's destination, length and expected digest. It does
not verify the installed bytes. The
[update flow below](#what-your-bootloader-still-needs-to-do) shows where this
call fits.

## What your bootloader still needs to do

1. Process incoming blocks with
   [`PackageCryptoSession`](https://docs.rs/suf2/latest/suf2/session/struct.PackageCryptoSession.html).
   Collect one package and reject conflicting duplicates. Its plaintext output
   is provisional, not permission to install or boot an image.
2. Assemble and verify the manifest as above. Check each authenticated region's
   address and length against your board's allowed destinations and image limits.
   Check that all required image bytes were received.
3. Read back each stored region and hash exactly the number of bytes specified
   in the signed manifest with
   [`Region`](https://docs.rs/suf2/latest/suf2/region/struct.Region.html).
   Compare the digest with the manifest's digest in constant time. Reject the
   update if any region differs.
4. Store the signed manifest so it survives a reset and commit only after all
   checks pass. Keep the destination image unbootable until then, and verify
   the stored manifest and image again on every boot.

If you write provisional data to flash, follow the specification's storage
and recovery requirements. Protect the loader, keys and boot policy, and
provide a trusted recovery path if installation fails.

Master keys may stay in hardware. The current key port returns derived package
keys as bytes, though; it does not accept opaque AES key handles.

For a concrete implementation, follow the RP2 demo's
[block collection](https://github.com/djwinter29-oss/suf2/blob/main/firmware-rs/boards/rp2/suf2-boot/src/update/collect.rs)
and [installed-image verification](https://github.com/djwinter29-oss/suf2/blob/main/firmware-rs/boards/rp2/suf2-boot/src/update/verify.rs).
The [board guide](https://github.com/djwinter29-oss/suf2/blob/main/firmware-rs/boards/README.md)
explains how to build the demos. They use public test keys, not product keys.
The demos and their crypto backends are not bundled with this crate. The
[API documentation](https://docs.rs/suf2/latest/suf2/),
[specification](https://github.com/djwinter29-oss/suf2/blob/main/docs/spec/suf2-specification.md)
and [integration guide](https://github.com/djwinter29-oss/suf2/blob/main/docs/implementers/platform-integration.md)
describe the contracts.

## Status and compatibility

Requires Rust 1.82 or newer. The crate is pre-1.0 and its public API may change.
Crate versions identify library releases, not wire-format versions; consult
the specification and release notes for compatibility.

Tests cover mock crypto ports, shared real-crypto vectors and C/Rust
differential checks. Full conformance and product qualification are not
established, and SUF2 has not had an independent security review. See
[support and validation](https://github.com/djwinter29-oss/suf2/blob/main/docs/project/support-and-validation.md)
for evidence and remaining limits.

Licensed under BSD-3-Clause; see
[LICENSE](https://github.com/djwinter29-oss/suf2/blob/main/firmware-rs/suf2/LICENSE).

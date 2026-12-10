# suf2

A portable Rust firmware authentication library for SUF2 updates, with
platform-supplied cryptography and key storage. This
`no_std`, heap-free, dependency-free library implements block processing,
signed-manifest verification, exact-length region hashing and a virtual
FAT16 drive.

It is not a complete bootloader or a hardware root of trust. Ordinary UF2 packages
are not authenticated SUF2 updates.

## Use

For example, to use the published 0.1.0 release:

```toml
[dependencies]
suf2 = "0.1.0"
```

Implement `CryptoPort` and `KeyPort` using an established cryptographic
library or compatible platform service. The crate supplies no cryptographic
backend or key store. Master keys may be hardware-held, but the current port
contract returns derived package keys as bytes; it does not accept opaque
AES key handles.

For example, hash one region's exact plaintext length with your backend:

```rust
use suf2::{CryptoPort, Status, DIGEST_SIZE, region::Region};

fn hash_region<C: CryptoPort>(
    crypto: &C,
    signed_length: u32,
    plaintext: &[u8],
) -> Result<[u8; DIGEST_SIZE], Status> {
    let mut region = Region::<C::Sha256>::new();
    region.init(crypto, signed_length)?;
    region.update(plaintext)?;
    let mut digest = [0; DIGEST_SIZE];
    region.finish(Some(&mut digest))?;
    Ok(digest)
}
```

This calculates a digest; it does not authorize an image. Compare it with
the region digest from an authenticated manifest after checking the
destination mapping.

## Integration responsibilities

- Enforce protected family, product, key and address policies.
- Collect one package, detect conflicting duplicates and verify exact coverage.
- Treat processed plaintext as provisional until the manifest signature and
  every stored region digest have been verified.
- Keep destinations ineligible during installation, retain the signed
  manifest durably, and verify installed bytes before commit and on every boot.
- Provide trusted recovery and protect the loader, keys and boot policy.

See the [API documentation](https://docs.rs/suf2), the
[SUF2 specification](https://github.com/djwinter29-oss/suf2/blob/main/docs/spec/suf2-specification.md)
and the
[integration guide](https://github.com/djwinter29-oss/suf2/blob/main/docs/implementers/platform-integration.md).
Board examples and crypto backends remain in the repository, outside this crate.

## Status and compatibility

The crate is currently pre-1.0; the public API may change. Crate versions describe
library releases, not wire-format versions. Consult the specification and
release notes for package compatibility.

Automated publication uses the final SUF2 release tag's version, not the
checked-in workspace's development version. See
[Rust crate publishing](https://github.com/djwinter29-oss/suf2/blob/main/docs/deployment/releasing.md#rust-crate-publishing)
for the release procedure.

The minimum supported Rust version is 1.82. The library is tested with
mock ports, shared real-crypto vectors and C/Rust differential checks.
These are library checks, not full format conformance or hardware qualification.
SUF2 has not had an independent security review and is not a product-qualified
bootloader. See
[support and validation](https://github.com/djwinter29-oss/suf2/blob/main/docs/project/support-and-validation.md)
for evidence and remaining limits.

Licensed under BSD-3-Clause; see LICENSE.

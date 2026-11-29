# Published Development Keys

This directory contains intentionally published, test-only key material for
the repository's development examples:

| File | Purpose |
| --- | --- |
| `signing-private.pem` | P-256 private signing key used by the Python and .NET packers |
| `signing-public.pem` | Matching public key provisioned by the development loader |
| `encryption-key.pem` | Public AES-256-GCM fixture for firmware provisioning and experimental dashboard encryption |

Both key files use PEM armor. The signing key is an asymmetric P-256 private
key in PKCS#8 PEM. The AES key uses a SUF2-specific PEM block containing its
key identifier, test-only marker, and 32-byte symmetric key; it is not a
generic OpenSSL AES-key format.

The [specification](../docs/spec/suf2-specification.md#61-identifiers) owns the
draft's key-selection and provisioning requirements. Current tools still derive
16-byte signing IDs and read opaque 16-byte AES IDs from these bundles.
The fixtures and tools have not migrated; follow
[prototype support](../docs/spec/suf2-specification.md#13-open-items) when
planning matching producer and device provisioning changes. Do not truncate
existing IDs to make them fit another contract.

These values are public because they are committed here. Anyone can inspect the
private signing key and AES key, so they provide no trust or confidentiality.
Use them only to build and exercise this repository's examples. Never use them
for a product or real firmware.

The CLI tools read signing keys from local files. The browser dashboard bundles
the public signing and AES fixtures for its default demo key modes. Choosing "Use my own
key" reads a user-selected key locally without uploading or persisting it, but
the page code can access it. Do not put product keys in this repository or
provide them to an untrusted web page.

For your own project, generate and manage your own signing and AES keys. Pass
the matching signing private key to the packer and provision its public key
with `SUF2_TRUSTED_KEYS`; provide project-specific AES PEM bundles with
`SUF2_DECRYPTION_KEYS`. Keep product keys outside this repository and do not
commit them. `SUF2_PRODUCTION=ON` rejects key material from this directory.

CLI packers emit signed-only packages. The dashboard can read AES PEM bundles
and experimentally encrypt firmware blocks or all blocks, including the
manifest; those packages are incompatible with current firmware.
The dashboard uses direct AES keys and random nonces but does not enforce that
older construction's shared per-key invocation budget. It has not implemented
the revised draft's HKDF-derived package keys or fresh salts and is not a fully
conformant encrypted producer. Existing AES bundles remain prototype direct-key
fixtures, not migrated dedicated master-key provisioning.
Only these exact public fixtures are permitted in the published demo module;
user keys must never be published. Do not publish firmware binaries or generated headers that
embed AES keys.
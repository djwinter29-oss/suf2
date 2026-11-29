# Published Development Keys

This directory contains intentionally published, test-only key material for
the repository's development examples:

| File | Purpose |
| --- | --- |
| `signing-private.pem` | P-256 private signing key used by the Python and .NET packers |
| `signing-public.pem` | Matching public key provisioned by the development loader |
| `encryption-key.pem` | Legacy direct AES-256-GCM fixture used by the current firmware key tooling |
| `master-key.pem` | Dedicated public test-only K_master fixture used by the current dashboard encryption profile |

The signing key is an asymmetric P-256 private key in PKCS#8 PEM. Both
symmetric keys use SUF2-specific PEM blocks, not generic OpenSSL AES-key
formats. The legacy AES bundle contains its old opaque 16-byte identifier and
32-byte direct AES key. The dedicated master-key bundle contains a test-only
marker and 32-byte K_master; its nonzero numeric key ID is configured
separately.

The [specification](../docs/spec/suf2-specification.md#61-identifiers) owns the
draft's key-selection and provisioning requirements. Python, .NET and firmware
still use earlier 16-byte identifiers. The dashboard uses numeric signing and
master-key IDs with the dedicated master fixture; it rejects the legacy direct
AES bundle. Follow
[prototype support](../docs/status.md) when
planning matching producer and device provisioning changes. Do not truncate
existing IDs to make them fit another contract.

These values are public because they are committed here. Anyone can inspect the
private signing key and AES key, so they provide no trust or confidentiality.
Use them only to build and exercise this repository's examples. Never use them
for a product or real firmware.

The CLI tools read signing keys from local files. The browser dashboard bundles
the public signing and master-key fixtures for its default demo key modes. Choosing "Use my own
key" reads a user-selected key locally without uploading or persisting it, but
the page code can access it. Do not put product keys in this repository or
provide them to an untrusted web page.

For your own project, generate and manage your own signing, legacy AES and
dedicated master keys separately. Pass
the matching signing private key to the packer and provision its public key
with `SUF2_TRUSTED_KEYS`. `SUF2_DECRYPTION_KEYS` still accepts only the legacy
direct-AES bundles; master-key provisioning for the current draft is not yet
implemented in firmware tooling. Keep product keys outside this repository
and do not commit them. `SUF2_PRODUCTION=ON` rejects key material from this
directory.

CLI packers emit signed-only packages. The dashboard uses the dedicated
master-key fixture for optional HKDF-derived package encryption. The current
firmware key tools still provision legacy direct AES keys and do not implement
the dashboard's draft encryption profile. Neither successful package tests nor
the published test keys establish receiver compatibility or product security.
Only these exact public fixtures are permitted in the published demo module;
user keys must never be published. Do not publish firmware binaries or generated headers that
embed AES keys.
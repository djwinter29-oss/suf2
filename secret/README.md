# Published Development Keys

This directory contains intentionally published, test-only key material for
the repository's development examples:

| File | Purpose |
| --- | --- |
| `signing-private.pem` | P-256 private signing fixture used by development packers and example builds |
| `signing-public.pem` | Matching public key provisioned by the development loader |
| `encryption-key.pem` | Legacy direct AES-256-GCM fixture; no current tool uses it |
| `master-key.pem` | Dedicated public test-only K_master fixture used by the dashboard and the development firmware builds |

The signing key is an asymmetric P-256 private key in PKCS#8 PEM. Both
symmetric keys use SUF2-specific PEM blocks, not generic OpenSSL AES-key
formats. The legacy AES bundle contains its old opaque 16-byte identifier and
32-byte direct AES key. The dedicated master-key bundle contains a test-only
marker and 32-byte K_master; its nonzero numeric key ID is configured
separately.

The [specification](../docs/spec/suf2-specification.md#61-identifiers) owns the
draft's key-selection and provisioning requirements. The dashboard and firmware
use numeric signing and master-key IDs (the development ID is 1) with the dedicated
master fixture and reject the legacy direct AES bundle. Python and .NET use
the same numeric IDs and master-key bundle. Follow
[prototype support](../docs/project/implementation-status.md) when
planning matching producer and device provisioning changes. Do not truncate
existing IDs to make them fit another contract.

These values are public because they are committed here. Anyone can inspect the
private signing key and AES key, so they provide no trust or confidentiality.
The default-key examples are workflow demonstrations only: signature and
encryption-tag verification still run, but anyone can sign an accepted update
or decrypt content encrypted with the demo master key. Successful checks do
not establish an authorized publisher or secret content when the keys are public.
Use them only to build and exercise this repository's examples. Never use them
for a product or real firmware.

The CLI tools read signing keys from local files. The browser dashboard bundles
the public signing and master-key fixtures for its default demo key modes. Choosing "Use my own
key" reads a user-selected key locally without uploading or persisting it, but
the page code can access it. Do not put product keys in this repository or
provide them to an untrusted web page.

For local tests, the Python and .NET CLIs provide
[`keygen`](../host/command-line-guide.md#generate-local-test-keys); its master bundles are also
marked test-only. For your own product, generate and manage signing and dedicated
master keys through a protected process, not this test-key command.
The legacy direct-AES fixture is not used by current tools. Pass
the matching signing private key to the packer and provision its public key
with `SUF2_TRUSTED_KEYS=ID:PATH`, and master keys with `SUF2_DECRYPTION_KEYS=ID:PATH`. Keep product keys outside this repository
and do not commit them. `SUF2_PRODUCTION=ON` rejects key material from this
directory.

All three packers support optional HKDF-derived package encryption with the
dedicated master-key format. The current
firmware key tools provision the same dedicated master-key format through
`SUF2_DECRYPTION_KEYS=ID:PATH`, rejecting legacy direct-AES bundles.
Neither successful package tests nor
the published test keys establish receiver compatibility or product security.
Only these exact public fixtures are permitted in the published demo module;
user keys must never be published. Do not publish firmware binaries or generated headers that
embed AES keys.
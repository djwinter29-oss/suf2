# Published Development Keys

This directory contains intentionally published, test-only key material for
the repository's development examples:

| File | Purpose |
| --- | --- |
| `signing-private.pem` | P-256 private signing key used by the Python and .NET packers |
| `signing-public.pem` | Matching public key provisioned by the development loader |
| `encryption-key.pem` | AES-256-GCM receiver test key provisioned by recovery firmware |

Both key files use PEM armor. The signing key is an asymmetric P-256 private
key in PKCS#8 PEM. The AES key uses a SUF2-specific PEM block containing its
key identifier, test-only marker, and 32-byte symmetric key; it is not a
generic OpenSSL AES-key format.

These values are public because they are committed here. Anyone can inspect the
private signing key and AES key, so they provide no trust or confidentiality.
Use them only to build and exercise this repository's examples. Never use them
for a product or real firmware.

The CLI tools read signing keys from local files. The browser dashboard bundles
this public signing fixture for its default demo mode. Choosing "Use my own
key" reads a user-selected key locally without uploading or persisting it, but
the page code can access it. Do not put product keys in this repository or
provide them to an untrusted web page.

For your own project, generate and manage your own signing and AES keys. Pass
the matching signing private key to the packer and provision its public key
with `SUF2_TRUSTED_KEYS`; provide project-specific AES PEM bundles with
`SUF2_DECRYPTION_KEYS`. Keep product keys outside this repository and do not
commit them. `SUF2_PRODUCTION=ON` rejects key material from this directory.

The host packers currently use the PEM signing key and emit signed-only
packages; they do not yet read the AES PEM bundle or create encrypted packages.
Encrypted producers need to enforce the shared per-key invocation budget
specified by SUF2. Do not publish firmware binaries or generated headers that
embed AES keys.
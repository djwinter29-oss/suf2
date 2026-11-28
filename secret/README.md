# Published Development Keys

This directory contains intentionally published, test-only key material used
by the repository's firmware development builds:

| File | Purpose |
| --- | --- |
| `signing-private.pem` | Signs the example firmware package |
| `signing-public.pem` | Provisioned by the development loader to verify packages |
| `signing-test-cert.pem` | Test certificate containing the matching public key |
| `encryption-key.jwk` | AES-256-GCM test key provisioned by recovery firmware |

These values are public because they are committed here. Anyone can inspect the
private signing key and AES key, so they provide no trust or confidentiality.
Use them only to build and exercise this repository's examples. Never use them
for a product or real firmware.

For your own project, generate and manage your own signing and AES keys. Pass
the matching signing private key to the packer and provision its public key
with `SUF2_TRUSTED_KEYS`; provide project-specific AES JWKs with
`SUF2_DECRYPTION_KEYS`. Keep product keys outside this repository and do not
commit them. `SUF2_PRODUCTION=ON` rejects key material from this directory.

The host packers currently support signing only. The AES key is for receiver
and firmware tests; its presence does not enable encrypted package creation.
Do not publish firmware binaries or generated headers that embed AES keys.
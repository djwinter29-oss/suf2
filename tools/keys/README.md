# Local Test-Key Tools

The repository's published development keys used by default builds are in
[`secret/`](../../secret/README.md). Never use those public credentials in
production.

This directory contains a generator for unique, machine-local test keys. The
generated files are ignored, created with owner-only permissions, and must not
be committed. Existing files are never overwritten.

```sh
python3 tools/keys/generate-keys.py
```

To add an AES key to existing signing material:

```sh
python3 tools/keys/generate-keys.py --aes-only
```

AES keys use a SUF2-specific PEM block. Its base64 payload contains the
`SUF2AES1` marker, a test-only flag, a nonzero opaque 16-byte key identifier,
and the 32-byte AES key. The identifier is not derived from the key; producer
and device must use the same identifier.

This is the current prototype bundle format. The
[specification](../../docs/spec/suf2-specification.md#61-identifiers) owns
draft provisioning requirements, and
[prototype support](../../docs/spec/suf2-specification.md#13-open-items)
records migration status. The generator and provisioning tools have not
migrated. Do not truncate existing IDs; a new contract requires matching
producer/device assignments and corresponding tooling changes.

AES provisioning does not enable encryption in the three host packers: those
remain signing-only. An external encryption/signing pipeline must implement the
applicable [specification construction](../../docs/spec/suf2-specification.md#72-independent-block-encryption).
These generators still produce the old direct-AES-key bundles and have not migrated.

Generated headers and binaries belong in ignored `build/`. Do not publish
headers or firmware binaries containing AES keys. CI artifact builds disable
AES provisioning explicitly. Select PEM bundles with the board CMake option
`SUF2_DECRYPTION_KEYS`; an explicit empty value provisions none.
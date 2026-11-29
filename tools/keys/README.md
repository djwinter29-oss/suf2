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

To create only a dedicated master-key bundle:

```sh
python3 tools/keys/generate-keys.py --master-only
```

The default command generates both symmetric formats. `encryption-key.pem`
uses the legacy `SUF2AES1` direct-AES bundle for existing firmware tooling.
`master-key.pem` uses a separate `SUF2KMR1` marker, a test-only flag and a
dedicated 32-byte K_master. Do not reuse the direct AES key as K_master. The
dashboard accepts only the dedicated master-key format; its numeric key ID is
entered separately and must match device provisioning.

The legacy firmware key-header generator does not yet provision this new
master-key format. The
[specification](../../docs/spec/suf2-specification.md#61-identifiers) defines
the current numeric ID and key-use requirements, while
[implementation status](../../docs/status.md) tracks which producers and
receivers have migrated.

Generated headers and binaries belong in ignored `build/`. Do not publish
headers or firmware binaries containing AES keys. CI artifact builds disable
AES provisioning explicitly. Select PEM bundles with the board CMake option
`SUF2_DECRYPTION_KEYS`; an explicit empty value provisions none.
# SUF2 dashboard

Use the browser dashboard to create signed SUF2 firmware packages, with
optional encryption. It processes firmware and keys in your browser and does
not upload them. It loads no third-party scripts, sets no cookies, and uses no
service workers or browser storage.

The dashboard creates packages for the current SUF2 profile, but that does
not establish full conformance or hardware validation. It is a prototype, not
a production release tool. See
[implementation status](../../docs/project/implementation-status.md) for
current support and evidence.

The default signing and encryption keys are intentionally public test
fixtures. They provide no production trust or confidentiality. Read the
[security boundary](#security-boundary) before using a private key, especially
with the hosted dashboard.

## Open the dashboard

Use the [hosted dashboard](https://djwinter29-oss.github.io/suf2/) or run a
local copy from the repository root:

```sh
tools/host/run_dashboard.sh
```

Open the URL printed by the launcher in a current browser with WebCrypto and
ES-module support. The local launcher uses Python 3 and the standard library;
there is no npm install step. Use HTTPS or localhost. Opening `index.html`
directly as a `file:` URL is not supported.

## Build a package

1. Select a `.bin`, `.hex`, `.ihex`, `.elf`, `.axf` or ordinary `.uf2` file.
   BIN has no address, so enter its target address. Addressed HEX, ELF and UF2
   inputs keep their addresses. ELF support is limited to little-endian
   executable files; BSS is not included.
2. Check the address ranges. Adjacent data is combined, gaps are preserved,
   and overlapping ranges are rejected. HEX gap filling is optional; any fill
   bytes become part of the signed package. Malformed or unsupported input is
   rejected rather than silently rebased or discarded.
3. Set the product name and family ID to values accepted by your receiver.
   The form starts with demo values; change them for your target. The security
   version is signed metadata, not rollback enforcement. The creator is
   informational, and the timestamp comes from your device clock.
4. Enter the signing-key ID configured on the receiver and select its matching
   private key. The ID is a label, not a hash of the public key. Signing is
   mandatory.
5. Choose **None**, **Firmware only** or **All blocks** for encryption. If you
   encrypt, enter the nonzero master-key ID and use the key provisioned on the
   receiver. The public demo key is for testing only and provides no
   confidentiality. See the [CLI guide](../../host/command-line-guide.md#signing-keys-and-optional-transit-encryption)
   for local key-generation instructions.
   Encryption does not hide package headers or image addresses.
6. Build and download the `.suf2` package. Key inputs are cleared after each
   attempt. **Reset form** also revokes the current download.

The dashboard accepts input files up to 16 MiB and includes at most 16 MiB of
image data, 1,024 regions and 65,536 blocks. These are dashboard limits, not
format limits. Intel HEX input also permits at most 16,384 separate data ranges
in record order; contiguous records are combined while parsing. Your receiver
must also accept the package's product, family, key IDs, addresses and size; a
valid signature does not make an image suitable for a device.
See the [specification](../../docs/spec/suf2-specification.md) for the format
and receiver requirements.

## Security boundary

**The hosted dashboard's scripts can read any private key you enter.** HTTPS
protects the connection, not against compromised hosting, altered scripts,
browser extensions or a compromised browser or operating system. Prefer a
reviewed offline copy or another trusted workflow for sensitive signing.

The dashboard does not upload or save your keys. However, the browser cannot
reliably erase key data from memory; clearing a field is not proof that the
key has been erased. Using a private key in the hosted page means trusting the
code served to your browser.

## Tests

If you are working on the dashboard, run its checks with Node.js 20 or newer
from the repository root. No npm install is needed:

```sh
npm --prefix host/direct run checks
npm --prefix host/direct test
```

The source-level input and packing APIs are the ES-module facades
`web/js/core/input.js` and `web/js/core/packer.js`. Input readers and address
normalization live under `web/js/core/input/`; key parsing lives under
`web/js/core/keys/`; package metadata, manifest signing, and block encoding
live under `web/js/core/output/`. Shared region normalization is in
`web/js/core/regions.js`, resource bounds are in `web/js/core/limits.js`, and
UF2 and SUF2 frame constants are grouped under `web/js/core/format/`. UI code
should use the facades rather than depend on these implementation modules.
The dashboard is static browser code, not a separately published JavaScript
package.

These tests check package creation and browser flows. They are not receiver
conformance or hardware tests. Separate
[firmware package checks](../../tests/firmware/native/test_package_verification.py)
exercise selected dashboard-generated packages through the portable library;
they do not install or boot firmware. See
[implementation status](../../docs/project/implementation-status.md) for
current evidence.

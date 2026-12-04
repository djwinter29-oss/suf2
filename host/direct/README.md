# SUF2 dashboard

Use the browser dashboard to create signed SUF2 firmware packages, with
optional encryption. It processes firmware and keys in your browser and does
not upload them. It loads no third-party scripts, sets no cookies, and uses no
service workers or browser storage.

The dashboard creates packages for the current SUF2 profile, but that does
not establish full conformance or hardware validation. It is a prototype, not
a production release tool. See
[support and validation](../../docs/project/support-and-validation.md) for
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
   rejected rather than silently rebased or discarded. For more than eight
   regions, expand **All address ranges** to review the complete map.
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

Build controls stay disabled while a package is being prepared. During block
encoding, the status shows completed blocks and a percentage; this does not
include the earlier parsing, hashing and signing stages. Navigating away clears
key inputs, drops the cached preview image and discards any unfinished build's
result. Re-enter custom keys before building again after returning.

The dashboard accepts input files up to 16 MiB and includes at most 16 MiB of
image data, 1,024 regions and 65,536 blocks. These are dashboard limits, not
format limits. Intel HEX input also permits at most 16,384 separate data ranges
in record order; contiguous records are combined while parsing. Your receiver
must also accept the package's product, family, key IDs, addresses and size; a
valid signature does not make an image suitable for a device.

Package encoding allocates one buffer for the complete output in addition to
the selected input and parsed image. Leave browser memory headroom beyond the
image-size limit; use a host tool with a streaming or file-writing path when
memory is constrained.

The preview checks the current address/fill options and package capacity
before enabling building. Input-size and block limits apply together: an
input at the maximum byte size may not fit once manifest blocks are included.
See the [specification](../../docs/spec/suf2-specification.md) for the format
and receiver requirements.

## Security boundary

**The hosted dashboard's scripts can read any private key you enter.** HTTPS
protects the connection, not against compromised hosting, altered scripts,
browser extensions or a compromised browser or operating system. Prefer a
reviewed offline copy or another trusted workflow for sensitive signing.

The dashboard does not upload or save your keys. However, the browser cannot
reliably erase key data from memory; clearing a field is not proof that the
key has been erased. To avoid parsing unchanged firmware twice, the dashboard
temporarily retains its parsed image after preview. It consumes that cache when
a build starts and drops it when the selection changes, the form resets or the
page is hidden. Browser memory cannot be reliably erased. Using a private key
in the hosted page means trusting the code served to your browser.

The dashboard refuses to initialize when embedded in a frame. The hosted
static-pages service does not provide repository-controlled response headers,
so this runtime check is not equivalent to a `frame-ancestors` response-header
policy.

## Tests

If you are working on the dashboard, run its dependency-free checks and unit
tests with Node.js 20 or newer from the repository root:

```sh
npm --prefix host/direct run checks
npm --prefix host/direct test
```

For a real-browser smoke test in Chromium, install the dashboard's development
dependencies and browser once, then run:

```sh
cd host/direct
npm ci
npx playwright install chromium
npm run test:browser
```

CI installs Chromium with its system dependencies before running these smoke
tests. On Linux, install system dependencies with
`npx playwright install-deps chromium`. The tests serve a temporary local
dashboard and cover BIN, Intel HEX gap filling, custom-key encryption,
downloads, frame refusal and same-origin-only requests. They do not validate
receiver conformance or hardware behavior.

Tests mirror the browser source paths and module names:
`web/core/input/intel-hex.js` maps to
`test/core/input/intel-hex.test.js`, `web/ui/app.js` maps to
`test/ui/app-bootstrap.test.js`, `web/ui/dashboard-app.js` maps to
`test/ui/app.test.js`, and `web/index.html` maps to `test/index.test.js`.
The UI behavior in `dashboard-app.js`, `firmware-preview.js` and `key-entry.js`
is exercised together by `test/ui/app.test.js`.
Shared fixtures stay in `test/fixtures.js` or beside the tests that use them.
Constants, barrel exports and small internal helpers are exercised through
their consumers rather than receiving placeholder test files.
The real-browser smoke tests live separately in `e2e/`; they use the public
demo key and an ephemeral test signing key, never a user key.

Browser sources mirror the Python library layout. `web/index.html` is the
entry point, `app.js` blocks framed execution before loading `dashboard-app.js`,
and UI code (`dashboard-app.js`, `firmware-preview.js`, `key-entry.js`,
styles, favicon and public demo keys) lives in `web/ui/`. The UI-free library
is under `web/core/`:

- `input/`: file input only, one reader per format (`bin.js`, `intel-hex.js`,
  `elf.js`, `uf2.js`), plus `detect.js` (extension to format), `loader.js`,
  `regions.js` and `address.js`.
- `keys/`: parsing and validation of the signing-key and master-key PEMs the
  dashboard accepts. It does not generate keys; use the command-line tools.
- `output/`: package metadata, manifest signing, block encoding and package
  assembly.
- `format/`: frame constants and resource bounds (`limits.js`).

Each folder exposes its API through `index.js`, and the UI imports only those.
The dashboard is static browser code, not a separately published JavaScript
package.

These tests check package creation and browser flows. They are not receiver
conformance or hardware tests. Separate
[firmware package checks](../../tests/firmware/native/test_package_verification.py)
exercise selected dashboard-generated packages through the portable library;
they do not install or boot firmware. See
[support and validation](../../docs/project/support-and-validation.md) for
current evidence.

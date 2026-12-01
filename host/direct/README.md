# SUF2 dashboard

A dependency-free static firmware packer. HTML, CSS and JavaScript modules use
WebCrypto in the browser; firmware parsing, signing and optional encryption
stay local. The page makes no network requests and uses no remote scripts,
analytics, cookies, service workers or browser storage.

The dashboard now emits the current draft's signed region manifest and
UF2-derived SUF2 transport, also implemented by the current firmware.
A dashboard-generated encrypted fixture is exercised by the library package
tests, but no full conformance or hardware validation is claimed. The dashboard
is not a production release tool. The Python and .NET CLIs also emit the current
profile. See [implementation status](../../docs/project/implementation-status.md).

The default signing and encryption choices use intentionally public test
fixtures. They are for demonstrations only and provide no production trust or
confidentiality. User-provided private keys stay in browser memory, but hosted
scripts can read any key entered into the page. Review and serve an offline
copy in a trusted environment before using private material.

## Folder layout

- [web/](web/): browser HTML, CSS and JavaScript.
  - [web/index.html](web/index.html): page entry point.
  - [web/css/](web/css/): styles.
  - [web/js/ui/](web/js/ui/): form interactions, local file selection and downloads.
  - [web/js/core/](web/js/core/): firmware parsing and package construction, independent of the page DOM.
- [test/](test/): Node tests for input parsing, package construction and the page flow.
- [package.json](package.json): check and test commands, run from this folder.
- [dashboard_site.py](dashboard_site.py): convenience tool for local serving and
  release staging, with safety and artifact checks in
  [tests/release/](../../tests/release/).

## Run locally

From the repository root:

```sh
tools/host/run_dashboard.sh
```

Open the URL printed by the launcher in a current browser with WebCrypto and
ES-module support. The launcher stages a temporary copy and stamps its
top-left app version from Git tags, commit height and working-tree state. The
version line shows the semantic version; its tooltip contains the full Git
identity. In VS Code, run **SUF2: Run versioned dashboard** from Tasks to use
the same launcher. A generic static server displays the source's debug marker.
HTTPS or localhost is required; opening `index.html` directly as a `file:`
URL is not supported. No dependency installation is needed.

Release staging requires a new or empty output directory and refuses symlinks.
It never clears existing contents; choose another output directory for a new
build. Staged sites and offline archives include the project license.

## Build a package

1. Select one `.bin`, `.hex`, `.ihex`, `.elf`, `.axf` or ordinary `.uf2` input.
   The extension selects the parser; file contents are still validated.
   Little-endian ELF32/64 `ET_EXEC` uses file-backed `PT_LOAD` bytes at
   `p_paddr`; BSS is excluded. Ordinary UF2 blocks retain their target
   addresses. BIN has no embedded address, so enter its target address.
2. The dashboard preserves every included byte at its source address. Adjacent
   data is merged into regions; gaps remain gaps and overlapping ranges fail.
   For HEX only, gap filling is an explicit option. Any selected fill bytes
   become part of the signed region. Input and included firmware are limited
   to 16 MiB.
3. Set the product name and target family ID. They default to `suf2 demo` and
   `0x12345678`. The family ID is signed in the manifest and repeated in every
   outer block. The security version defaults to `0`, and the creator defaults
   to `demo user`. The dashboard adds a timestamp from your device clock when
   you build. These values do not grant trust or enforce rollback.
4. Enter the signing-key ID configured on the receiver. This numeric ID is a
   label, not a hash of the public key. The selected private key must match the
   public key provisioned for that ID. Signing is mandatory.
5. Choose **None**, **Firmware only** or **All blocks**. For encryption, enter
   the nonzero numeric master-key ID configured on the receiver and select
   either the public demo K_master or a local SUF2 AES-256 MASTER KEY PEM bundle.
   The dashboard creates a fresh salt, derives one package key with
   HKDF-SHA-256 and uses the global block number for each AES-GCM nonce.
   Package headers and image addresses remain visible.
6. Build and download `.suf2`. Key inputs are cleared after each attempt.
   **Reset form** also revokes the current download.

The dashboard currently limits packages to 1,024 regions, 65,536 blocks and
16 MiB of included image bytes. These are local prototype limits, not format
limits.

### Input validation

Intel HEX checks record checksums and EOF, supports the standard address and
start-address records, and retains the data-record addresses. ELF must be
little-endian ELF32/64 `ET_EXEC`; file-backed load segments retain physical
addresses and BSS is excluded. UF2 input must contain complete ordinary
main-flash blocks with supported flags, consistent metadata, unique indices,
valid lengths and addresses, and zero padding. SUF2 input, overlaps, unsupported
extensions and malformed records are rejected. Entry-point records do not
change the target address ranges.

## SUF2 package layout emitted

The [specification](../../docs/spec/suf2-specification.md) owns the manifest,
transport layout and cryptographic construction. This prototype merges
adjacent included bytes into maximal regions, numbers manifest fragments first,
then numbers image chunks in increasing address order. These ordering choices
are producer behavior, not receiver requirements.

For encrypted output, a dedicated SUF2 AES-256 MASTER KEY PEM bundle supplies
K_master and a test-only marker. It is distinct from the legacy direct-AES
bundle, which the dashboard rejects. A nonzero
numeric master-key ID is entered separately; device provisioning must map that
ID to the same K_master. A fresh salt is generated for each build; failed
encryption runs produce no download. Do not treat successful
cryptographic tests as evidence of receiver or hardware conformance.

The dashboard's local region, block and image limits can exceed a demo loader's
configured capacities. Match its product, family, authorized key IDs, image
mapping and reception limits before copying a package to SUF2BOOT. Selecting
**None** disables transit encryption, not signing.

The target address in the signed region table is in the target's address
namespace. A receiver's protected platform policy resolves that address to a
storage or execution destination. The dashboard does not supply signing trust,
target policy, rollback enforcement or a secure key-provisioning process.

## Security boundary

**Hosted scripts can read any private key you provide.** HTTPS protects
transport, not against compromised hosting, altered scripts, browser
extensions, or a compromised browser/OS. The page CSP is defense in depth, not
a trust anchor. Prefer a reviewed offline workflow for sensitive signing.

The dashboard does not upload or persist user keys. JavaScript strings,
browser-managed file data and cryptographic objects cannot be reliably
zeroized; clearing fields cannot guarantee secure memory erasure. A
self-signed certificate is not a trust anchor and does not make a signing key
trusted by a device.

## Tests

Node 20 or newer; no npm install required:

```sh
npm --prefix host/direct run checks
npm --prefix host/direct test
```

Tests independently verify a signed manifest, region digests, transport
headers, sparse input preservation and decryption of both encryption modes.
They are producer unit tests, not receiver, conformance or hardware evidence.
Separately, the [firmware package tests](../../tests/firmware/native/test_package_verification.py)
exercise frozen dashboard packages through portable library APIs using the RP2
Mbed TLS port. They verify authentication, coverage and region digests, not
demo installation or boot. This is not full encrypted conformance or board validation.

### Module API

[input.js](web/js/core/input.js) exports
`parseFirmwareSegments(input, { format, base, fillGaps, fill })`, which returns
`{ regions, base, totalBytes, filledGaps }`. Each region is
`{ address, bytes }`; addressed input infers its lowest included address, and
BIN requires `base`. Sparse regions are retained and adjacent segments merge.
`fillGaps` is available only for explicit HEX gap filling. Malformed input
throws.

[packer.js](web/js/core/packer.js) exports
`await packSigned({ regions, productName, signingKeyId, familyId, securityVersion,
timestamp, creator, privateKeyPem, encryptionMode, masterKeyId, masterKeyPem },
crypto)`. `regions` is a nonempty array of `{ address, bytes }`; `encryptionMode`
is `"none"`, `"firmware"` or `"all"`. It returns the package bytes, manifest,
region and block counts, and encryption summary. The optional `crypto` argument
defaults to browser `globalThis.crypto`.

`parseMasterKey(pem)` reads the dedicated `SUF2KMR1` PEM bundle and returns
`{ key, testOnly }`. The current draft's u32 master-key ID is entered
separately. Callers must clear returned key bytes.

## GitHub Pages

The dashboard is published at <https://djwinter29-oss.github.io/suf2/>.
The Pages workflow checks out a release tag, runs the dashboard checks and
tests, and deploys a fixed list of public static assets. Demo keys are public
test fixtures only. Publishing or passing tests does not establish receiver
compatibility or hardware validation.

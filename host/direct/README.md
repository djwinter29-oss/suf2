# SUF2 dashboard

A dependency-free, static, signed-only firmware packer. HTML, CSS and ES modules
run entirely in the browser using WebCrypto. There are no remote scripts, fonts,
uploads, analytics, cookies, service workers, or local/session storage.

**Encryption is not supported.** Firmware remains readable. AES-GCM support is
deferred until a global, shared per-key invocation budget can be enforced across
all producers, including discarded outputs and retries.

The default signing option uses the intentionally public development key
bundled with the page, on both localhost and GitHub Pages. It is only for
demonstrations with matching test-key-trusting loaders, never for products.
Choose **Use my own key** to reveal the local file and paste inputs.

## Folder layout

- [web/](web/): browser HTML, CSS and JavaScript.
  - [web/index.html](web/index.html): page entry point.
  - [web/css/](web/css/): styles.
  - [web/js/ui/](web/js/ui/): form interactions, local file selection and downloads.
  - [web/js/core/](web/js/core/): firmware parsing and signed-package construction, independent of the page DOM.
- [test/](test/): Node tests for the browser modules.
- [package.json](package.json): check and test commands, run from this folder.

## Run locally

From the repository root:

```sh
python -m http.server 8000 --bind 127.0.0.1 --directory host/direct/web
```

Open `http://localhost:8000`. Use a current browser with WebCrypto and ES modules.
HTTPS or a localhost secure context is required; opening `index.html` directly as
a `file:` URL is not supported. No build or dependency installation is needed.

1. Select BIN, Intel HEX, or little-endian ELF32/64 ET_EXEC firmware. Check the
   detected format. Both the input and the normalized image are limited to 16 MiB.
2. Enter the vendor's 32-hex-digit product ID and required execution base. BIN is
   mapped at this base. For HEX/ELF it must be the lowest included byte address.
3. If the image has gaps, provide **both** an exclusive end address and a fill byte.
   The same pair can explicitly add trailing fill. All file-backed bytes must fit;
   no out-of-range segments are discarded. Overlaps, including identical overlaps,
   are rejected. ELF uses PT_LOAD `p_filesz` at `p_paddr`, requires
   `p_filesz <= p_memsz`, and ignores BSS. HEX start-address records and ELF entry
   points do not override the base.
4. Keep **Use public demo key (test only)** for demonstrations, or choose
   **Use my own key** and supply one unencrypted ECDSA P-256 PKCS#8 PEM
   (`BEGIN PRIVATE KEY`) file or paste its contents. SEC1 (`BEGIN EC PRIVATE KEY`),
   encrypted PEM, other curves, and certificates are not accepted.
5. Sign and download `.suf2`. User key fields and application references are
   cleared after each packing attempt. Clear all also revokes the current
   download and returns to demo mode.

Output uses the previous transport draft described in
[`suf2-specification.md` section 13](../../docs/spec/suf2-specification.md#13-open-items):
256-byte manifest, domain-separated SHA-256/ECDSA signature in P1363 low-S form,
point-derived signing-key ID, manifest-derived package ID, and ascending 512-byte
UF2 blocks with a 68-byte transport header and 256-byte image chunks. Block 0
has address zero; image blocks carry their intended execution addresses.
Transport flags, AES-key identifier, nonce and tag are zero in signed-only
packages. The manifest contains one plaintext digest and no encryption fields.
The revised draft's flags 2/3, per-block encryption and encrypted manifest
transport are not implemented by this dashboard.
The dashboard supplies no signing trust:
devices must already trust a provisioned signing key and enforce product/range
policy. It does not add anti-rollback protection.

## Security boundary

**Hosted scripts can read any private key you provide.** HTTPS protects transport,
not against compromised hosting, altered scripts, browser extensions, or a
compromised browser/OS. The restrictive page CSP is defense in depth, not a trust
anchor. Review the source and serve an offline copy in a trusted environment.
For production signing, prefer a reviewed offline CLI or an HSM-backed signing
pipeline. Never use production keys on an untrusted hosted dashboard.

User private keys are used in memory only; the bundled demo key is public and
remains part of the page's static assets. A temporary extractable WebCrypto import
derives public coordinates, then signing uses a non-extractable import. DER bytes
are overwritten and key references released. JavaScript strings, browser-managed
file data, and cryptographic objects cannot be reliably zeroized; clearing inputs
does not guarantee secure memory erasure. A self-signed certificate is not a trust
anchor and does not make a signing key trusted by a device.

## Tests

Node 20 or newer; no npm install required:

```sh
npm --prefix host/direct run checks
npm --prefix host/direct test
```

Tests use Node's built-in runner and `crypto.webcrypto`, independently verify a
real signed package, inspect the wire layout, and reject malformed/sparse inputs.

### Module API

[input.js](web/js/core/input.js) exports `parseFirmware(input, { format, base, end, fill })`, where
`input` is an `ArrayBuffer` or `Uint8Array`, `format` is `"bin"`, `"hex"`, or
`"elf"`, and addresses/fill are numbers. Omit both `end` and `fill` for contiguous
input. It returns a normalized `Uint8Array`; malformed input throws.
`parseFirmware` is also re-exported by [packer.js](web/js/core/packer.js).

[packer.js](web/js/core/packer.js) exports
`await packSigned({ image, base, productId, privateKeyPem }, crypto)`, with a
normalized `Uint8Array`, numeric base, 32-hex-character product ID, PEM string,
and optional WebCrypto provider (defaults to browser `globalThis.crypto`).
It returns `{ bytes, manifest, packageId, signingKeyId, imageDigest }`, all
`Uint8Array` values. Node callers can pass `webcrypto` from `node:crypto` and
write `bytes` with `node:fs`; no private key is returned.

## GitHub Pages

The public dashboard is at <https://djwinter29-oss.github.io/suf2/>.
The site is updated on each release, not on every push.
The [Pages workflow](../../.github/workflows/publish-dashboard.yml) checks out
the release tag, runs the dashboard checks and tests, and deploys only the seven
public static assets plus a `version.txt`. The public demo signing key is
included in `js/ui/demo-key.js`; the staging verifier requires it to match the
published fixture exactly. Host CLIs, user keys, AES keys and other test
fixtures are never published. The `css/` and `js/` subfolders are preserved in
the published site and offline archive. `tools/host/dashboard_site.py` stages that file
list, inserts the release version in the page header, and refuses to deploy if
anything else is in it. A source checkout shows `App v0.0.0-debug` in the header.

The Pages source must be set to *GitHub Actions*; see
[Releasing SUF2](../../docs/deployment/releasing.md#one-time-repository-setup).
Each release also attaches the same files as `suf2-dashboard-vX.Y.Z.zip` for
offline use. The dashboard is served at the repository's Pages root, not a
`/host/direct` subpath.

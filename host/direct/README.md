# SUF2 dashboard

A dependency-free, static, authenticated firmware packer with experimental
AES-256-GCM encryption. HTML, CSS and ES modules
run entirely in the browser using WebCrypto. There are no remote scripts, fonts,
uploads, analytics, cookies, service workers, or local/session storage.

**Encryption is experimental, not full encrypted-producer conformance.**
It uses fresh random 12-byte nonces and rejects repeats within one package, but
does not enforce that older direct-key construction's shared AES-key lifetime budget.
Encrypted output uses the earlier per-block transport and is rejected by current SUF2
firmware. Leave encryption at **None** for current-loader compatibility.

**Sparse region-table support is draft-only.** The current specification uses
a custom `SUF2` first magic, target MCU family IDs, unsigned 32-bit signing/AES key IDs,
a 44-byte header with a repeated package salt, variable image chunks up to 432 bytes,
image flags 8/9 and manifest flags 10/11, globally numbered blocks,
HKDF-derived package keys and implicit block-number nonces,
a fixed-width 12-byte product name, informational creation metadata,
and a 160-to-280-byte signed region manifest with familyID/security_version. Manifest zero
and images 1 ... N must match their types; R_max bounds variable region counts,
encrypted key IDs are nonzero and receiver derivation is cached per session.
Rollback enforcement remains out of scope. Boot uses its region table without
transport chunk boundaries. This dashboard still emits contiguous-image packages. Its
explicit HEX gap-fill option creates included filler bytes; it does not emit
sparse packages or implement the new manifest and cryptographic domains.
It still uses the earlier 16-byte signing and AES key IDs.
Its product input remains an opaque 16-byte ID entered as 32 hexadecimal
digits, not the draft's printable ASCII name.

The default signing option uses the intentionally public development key
bundled with the page, on both localhost and GitHub Pages. It is only for
demonstrations with matching test-key-trusting loaders, never for products.
Choose **Use my own key** to reveal the local file and paste inputs.
Encryption independently offers the published demo AES key or a local SUF2
AES-key PEM bundle. The public AES key provides no confidentiality, even when
used with a private signing key.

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

1. Select the firmware file directly. The default filter contains only `.bin`,
   `.hex`, `.ihex`, `.elf`, `.axf` and `.uf2`. Browsers supporting
   `showOpenFilePicker` also offer individual BIN, Intel HEX, ELF and UF2 filters,
   plus **All files (*.*)** to remove filtering. A private picker MIME label
   avoids browser MIME associations adding unsupported extensions such as
   `.exe` and `.com`; it does not declare or validate the file's content type.
   Other browsers use the standard combined extension filter; native filter
   controls vary by browser and platform.
   The extension determines BIN, Intel HEX, ELF or UF2, ignoring
   case. The detected format is displayed automatically, with no manual selector.
   Unsupported or missing extensions are rejected after selection.
   HEX/ELF contents are still validated, not trusted from the filename.
   ELF must be little-endian ELF32/64 ET_EXEC. Ordinary UF2 blocks are validated too.
   Both the input and the normalized
   image are limited to 16 MiB.
2. Enter the vendor's 32-hex-digit product ID. Only BIN asks for an execution base.
   For HEX, ELF and UF2, the lowest included address is detected and displayed;
   no manual base is used. HEX retains record addresses, ELF uses file-backed
   PT_LOAD bytes at `p_paddr` and excludes BSS, and UF2 retains target addresses.
   Entry-point records do not override the base. For sparse HEX input, explicitly
   enable **Fill address gaps in this HEX image** and review the displayed range.
   The fill byte defaults to `0xFF` and can be changed; it must suit your target.
   The range spans the lowest loaded address through the last loaded byte,
   without trailing padding. Every missing byte in that range becomes part of
   the signed, installed image. Gap filling resets when a new file is selected.
   Other input formats still require contiguous data. All overlaps are rejected;
   no addresses are rebased or loaded bytes discarded.
   Linear HEX records may cross 64 KiB boundaries; type-02 segment offsets wrap
   within their segment. Resulting gaps require the same explicit filling;
   overlaps and 32-bit overflow still fail.
3. Choose **None**, **Firmware only** (plaintext manifest), or **All blocks**
   (including the manifest). Signing remains mandatory in every mode.
4. For encryption, keep the public demo AES key or choose **Use my own AES key**
   and supply exactly one SUF2 AES-256 KEY PEM file or pasted bundle, up to
   16 KiB. It contains the key ID, test-only flag and 32-byte key, not PKCS#8.
   Confirm the experimental limitations before each encrypted build.
5. Keep **Use public demo key (test only)** for demonstrations, or choose
   **Use my own key** and supply one unencrypted ECDSA P-256 PKCS#8 PEM
   (`BEGIN PRIVATE KEY`) file or paste its contents. SEC1 (`BEGIN EC PRIVATE KEY`),
   encrypted PEM, other curves, and certificates are not accepted.
6. Sign and download `.suf2`. User key fields and application references are
   cleared after each packing attempt. Clear all also revokes the current
   download and returns to demo mode.

### UF2 input limits

UF2 input must be one complete ordinary main-flash image. Supported flags are
zero or `familyID present` (0x2000), consistent across the file. All three magic
values, complete 512-byte blocks, declared count, unique in-range block numbers,
consistent family/file-size metadata, 4-byte-aligned addresses and payload lengths
(4 to 476 bytes), zero padding and 32-bit address bounds are checked. Blocks may
be reordered. Every declared payload byte is included, even if a previous converter
used some of those bytes as image padding.

SUF2 packages, non-main-flash blocks, file containers, MD5 extensions, extension
tags, concatenated families, gaps and overlaps are rejected; unsupported blocks
are not silently skipped. The source family ID is not an authorization mechanism
or a substitute for the new package's product ID and signature. See the
[upstream UF2 layout](https://github.com/microsoft/uf2#file-format).

With **None**, output uses the previous transport draft described in
[`suf2-specification.md` section 13](../../docs/spec/suf2-specification.md#13-open-items):
256-byte manifest, domain-separated SHA-256/ECDSA signature in P1363 low-S form,
point-derived signing-key ID, manifest-derived package ID, and ascending 512-byte
UF2 blocks with a 68-byte transport header and 256-byte image chunks. Block 0
has address zero; image blocks carry their intended execution addresses.
Transport flags, AES-key identifier, nonce and tag are zero in signed-only
packages. The manifest contains one plaintext digest and no encryption fields.
Encrypted output uses the earlier per-block draft's flags 2/3 and `SUF2-BLOCK-AEAD`,
binding the actual block number, including 0 for the manifest. Plaintext blocks
have zero AES-key ID, nonce and tag; encrypted blocks use one AES-key ID and
carry their own nonce and tag. All useful lengths, addresses and signed fields
are unchanged. No private signing key or AES key is placed in a package.
The result reports encryption coverage, AES-key ID and transport contract.
The dashboard supplies no signing trust:
devices must already trust a provisioned signing key and enforce product/range
policy. It does not add anti-rollback protection.

### Random-nonce limitation

Random nonces reduce collision risk; they do not guarantee uniqueness across
packages, sessions or producers. The older direct-key construction requires at most 2^32 AES-GCM
encryption invocations over one key's lifetime, shared across all producers,
including discarded encryptions and retries. Encrypting a manifest counts too;
copying or downloading an existing package does not.

This static dashboard has no shared ledger, key-lifetime tracking or
cross-session nonce history. A new tab, new key label or local counter cannot
reset or establish a key's lifetime allowance. Its per-package repeat check is
not a replacement for shared accounting. The warning acknowledgement does not
enforce the budget. Do not claim encrypted-producer conformance or production
suitability; a protected provisioning/signing workflow must address these
requirements before using this older encryption construction for products.

The revised specification replaces that construction with dedicated master
keys, HKDF-SHA-256 package keys, fresh 16-byte salts and implicit block-number
nonces. It does not require the old shared block-invocation ledger, but still
requires fresh-salt/new-run rules and assessment of collision and GCM limits.
This dashboard has not migrated; changing the documentation does not repair
its existing encrypted output or remove its random-nonce limitations.

## Security boundary

**Hosted scripts can read any private key you provide.** HTTPS protects transport,
not against compromised hosting, altered scripts, browser extensions, or a
compromised browser/OS. The restrictive page CSP is defense in depth, not a trust
anchor. Review the source and serve an offline copy in a trusted environment.
For production signing, prefer a reviewed offline CLI or an HSM-backed signing
pipeline. Never use production keys on an untrusted hosted dashboard.

User private keys are used in memory only; the bundled demo signing and AES keys
are public and remain part of the page's static assets. A temporary extractable WebCrypto import
derives public coordinates, then signing uses a non-extractable import. DER bytes
are overwritten and key references released. AES keys are imported as
non-extractable encryption-only keys; decoded AES bytes are overwritten.
JavaScript strings, browser-managed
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
real signed package, independently decrypt both encryption modes, check AAD
tampering and short final chunks, exercise demo/custom key controls, and reject
malformed PEM and firmware inputs. These are not receiver or hardware evidence.

### Module API

[input.js](web/js/core/input.js) exports `parseFirmware(input, { format, base, end, fill, fillGaps })`, where
`input` is an `ArrayBuffer` or `Uint8Array`, `format` is `"bin"`, `"hex"`, or
`"elf"` or `"uf2"`, and addresses/fill are numbers. BIN requires `base`; for
addressed formats it may be omitted to infer the lowest address. If supplied,
it must match that address. Omit both `end` and `fill` for contiguous input.
Explicit `end`/`fill` options remain available to module callers.
For HEX only, `fillGaps: true` with an explicit `fill` and no `end` infers the
exclusive end immediately after the last loaded byte. `fillGaps` defaults to
false; supplying `fill` alone without this opt-in still fails. The dashboard
uses this mode only after per-file user selection, with the range displayed.
It returns a normalized `Uint8Array`; malformed input throws.
`parseFirmwareImage(input, options)` uses the same contract and returns
`{ image, base }`; the dashboard uses it to display and sign the inferred base.
`parseUf2(input)` returns validated addressed segments for ordinary UF2.
`parseFirmware` is also re-exported by [packer.js](web/js/core/packer.js).

[packer.js](web/js/core/packer.js) exports
`await packSigned({ image, base, productId, privateKeyPem, encryptionMode, encryptionKeyPem }, crypto)`, with a
normalized `Uint8Array`, numeric base, 32-hex-character product ID, PEM string,
and optional WebCrypto provider (defaults to browser `globalThis.crypto`).
`encryptionMode` defaults to `"none"`; `"firmware"` and `"all"` require
`encryptionKeyPem`. Nonces are generated internally and cannot be supplied.
It returns `{ bytes, manifest, packageId, signingKeyId, imageDigest,
encryptionMode, encryptedBlocks, encryptionKeyId, encryptionTestOnly }`;
byte fields are `Uint8Array` values, and `manifest` is the plaintext signed
manifest even for encrypted output. `encryptedBlocks` is the number of
successful encryptions in this output, not a lifetime budget ledger.
`parseAesKey(pem)` validates the SUF2 PEM bundle and returns `{ id, key, testOnly }`;
callers are responsible for clearing the returned raw key bytes.
Node callers can pass `webcrypto` from `node:crypto` and
write `bytes` with `node:fs`; no private key is returned.

## GitHub Pages

The public dashboard is at <https://djwinter29-oss.github.io/suf2/>.
The site is updated on each release, not on every push.
The [Pages workflow](../../.github/workflows/publish-dashboard.yml) checks out
the release tag, runs the dashboard checks and tests, and deploys only the seven
public static assets plus a `version.txt`. The public demo signing and AES keys are
included in `js/ui/demo-key.js`; the staging verifier requires it to match the
published fixtures exactly. Host CLIs, user keys and other test
fixtures are never published. The `css/` and `js/` subfolders are preserved in
the published site and offline archive. `tools/host/dashboard_site.py` stages that file
list, inserts the release version in the page header, and refuses to deploy if
anything else is in it. A source checkout shows `App v0.0.0-debug` in the header.

The Pages source must be set to *GitHub Actions*; see
[Releasing SUF2](../../docs/deployment/releasing.md#one-time-repository-setup).
Each release also attaches the same files as `suf2-dashboard-vX.Y.Z.zip` for
offline use. The dashboard is served at the repository's Pages root, not a
`/host/direct` subpath.

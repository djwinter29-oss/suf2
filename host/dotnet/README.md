# .NET SUF2 desktop app and CLI

The `suf2/` project is one executable with two launch modes. With no arguments,
it opens an Avalonia desktop window containing the existing Direct Dashboard.
The dashboard assets are bundled with the app and served from a loopback-only
local server; it does not load scripts or assets from the network. Any
arguments select the existing .NET CLI, and `--cli` can be used as an explicit
prefix.

The Avalonia UI uses the Direct Dashboard package builder. The CLI remains the
independent signed-only .NET packer described below; its 256-byte manifest
format and feature set are not the same as the dashboard's region-based format.
The CLI does not implement AES-GCM, device policy, or product signing-key
management.

Requires .NET SDK 10. On Linux, Avalonia WebView needs WPE WebKit or WebKitGTK.
For Debian 13, install `libwpewebkit-2.0-1`; alternatively WebKitGTK can be
installed with `libgtk-3-0 libwebkit2gtk-4.1-0 libsoup-3.0-0`. Windows uses
WebView2, and macOS uses the system WKWebView.

```sh
dotnet build host/dotnet/suf2.slnx -c Release
dotnet run --project host/dotnet/suf2/suf2.csproj -c Release
dotnet run --project host/dotnet/suf2/suf2.csproj -c Release -- --help
dotnet run --project host/dotnet/suf2/suf2.csproj -c Release -- --cli pack \
  --input firmware.bin --output firmware.suf2 --key signing-private.pem \
  --product-id 00112233445566778899aabbccddeeff --base 0x08004000
```

The solution contains the app under `suf2/` and focused tests under `tests/`.
Run both with:

```sh
dotnet test host/dotnet/suf2.slnx -c Release
```

Independent wire-format checks (Python 3 and OpenSSL required):

```sh
python3 host/dotnet/selfcheck.py
```

The selfcheck covers CLI BIN/HEX/ELF conversion, malformed inputs, exact
signed-only wire fields, low-S signatures and independent OpenSSL signature
verification. Temporary test keys and packages are kept in the ignored
`host/dotnet/.checks/` directory and removed after the run.

Generate an **unencrypted PKCS#8 P-256 private PEM** in a private signing
environment, for example with `openssl genpkey -algorithm EC -pkeyopt
ec_paramgen_curve:P-256 -out signing-private.pem`. Do not commit private keys.
SEC1 `EC PRIVATE KEY`, encrypted PEM, other curves and public-only PEM are rejected.

## Commands and input rules

`pack` requires `--input`, `--output`, `--key`, `--product-id` (exactly 32 hex
characters), and `--base`. Addresses accept decimal or `0x` hexadecimal. Base
must fit a 32-bit unsigned address. `--end` is exclusive and may equal
`0x100000000`; `--fill` is a decimal or `0x` byte from 0 to 255. Options may
appear in any order; duplicate and unknown options are errors.

* **BIN:** mapped at the explicitly supplied base. Empty images are rejected.
* **Intel HEX:** checksums, lengths, EOF and record types 0–5 are checked.
  Extended segment/linear addresses are applied; type 3/5 entry points are
  validated but do not change the load base. Overlaps, trailing records and
  32-bit address overflow are rejected. Data records may not cross a 64 KiB
  address window.
* **ELF:** only little-endian ELF32/ELF64 `ET_EXEC`. `PT_LOAD` file bytes are
  mapped at `p_paddr`, not `p_vaddr` or the entry point. Bounds and
  `filesz <= memsz` are checked. BSS (`memsz - filesz`) is **not** synthesized.
  Extended program-header counts are unsupported.

For HEX/ELF, base must equal the lowest address containing loaded file bytes.
All loaded bytes must fit the selected range: no section or segment is silently
discarded. Loaded segments must never overlap, even if their bytes agree.
Input files are limited to 16 MiB, including HEX text and ELF metadata. The
resulting contiguous image must contain 1 byte to 16 MiB and stay inside the
32-bit address space.

Gaps, including an explicitly extended tail, are rejected unless **both**
`--end` and `--fill` are supplied. For example, add `--end 0x08008000 --fill
0xff` to deliberately materialize holes and a tail up to that address. A fill
without an end is always rejected; an end alone is allowed only if it exactly
matches an already contiguous image's natural end.

Output uses exclusive creation and refuses overwrite. Failures go to stderr
with a nonzero exit code, without stack dumps or key contents.

## Revised signed-only package

The manifest is exactly 256 bytes: `SUF2MFST`, product ID, execution base,
plaintext length, signing-key ID, plaintext SHA-256, 112 zero reserved bytes,
and a fixed-width P1363 ECDSA P-256 signature. The signature is over
`SUF2-MANIFEST\\0` followed by manifest bytes 0–191, hashed once with SHA-256;
the signer normalizes `s` to low-S. The package ID is the first 16 bytes of
SHA-256 over the complete manifest.

Each UF2 block has flags `0x2001`, payload size 476 and the existing SUF2 family
ID. Its 68-byte transport header carries the package ID, signed-only flags
zero, zero encryption-key ID, useful length, and zero nonce/tag. Block 0
carries the manifest at target address 0 with useful length 256. Image chunks
carry plaintext at the signed execution base plus their 256-byte image offset;
unused content and the 152-byte reserved tail are zero. The selfcheck validates
block count, addresses, lengths, padding, manifest reserved bytes, signature,
package ID and complete plaintext hash. It also checks the signature
independently with OpenSSL. This packer does not parse packages or replace
receiver, bootloader or platform enforcement.

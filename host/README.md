# Host firmware tools

The host tools include a Python CLI, a .NET Avalonia desktop app with CLI mode,
and a browser dashboard. The .NET desktop UI embeds the same local dashboard
assets as the browser version. Its UI therefore uses the dashboard's region
manifest and optional encryption implementation; the .NET CLI remains an
independent signed-only packer using the earlier contiguous-image profile.
Those two .NET modes do not currently produce the same package format.

The Python and .NET CLI prototypes use a 256-byte manifest, a 68-byte transport
header in every block, and addressed 256-byte image chunks. The dashboard uses
the region-table draft format and supports optional package encryption. These
are implementation details of runnable prototypes, not proof of full draft
conformance or platform assurance. See the
[specification](../docs/spec/suf2-specification.md) and
[prototype support](../docs/status.md) for the contract and implementation
status.

All formats use standard UF2 first magic `0x0A324655`. The CLI key tooling
derives 16-byte signing IDs, while the dashboard uses the region-profile
identifier fields. Product inputs differ between the CLI's opaque 16-byte IDs
and the dashboard's printable ASCII names. Tests cover producer-local behavior,
not the complete receiver/platform catalogue.

| Application | Use |
| --- | --- |
| [python/](python/) | Python CLI for build scripts and automation |
| [dotnet/](dotnet/) | Avalonia desktop app using the Direct Dashboard, plus its existing .NET CLI |
| [direct/](direct/) | Static browser dashboard, deployable to GitHub Pages |
| [../secret/](../secret/README.md) | Published development-only signing and AES keys |
| [../tools/keys/](../tools/keys/README.md) | Optional local test-key generation |

Python and the .NET CLI pack BIN, Intel HEX and little-endian ELF32/ELF64 into
the earlier signed-only profile. The dashboard also accepts ordinary UF2 input
and can produce region-based packages with optional encryption. The current
host implementations are prototypes; see the support status before relying on
any profile for a product.
Authentication is mandatory.
No tool offers an unsigned option.

Open the [public dashboard](https://djwinter29-oss.github.io/suf2/) to try
browser packing with the bundled public demo signing key, or select your own
key locally.

## Running from the source tree

Each script works from any directory and needs no install step:

| Script | Runs |
| --- | --- |
| `tools/host/run_python.sh ARGS` | the Python CLI (needs the `cryptography` package) |
| `tools/host/run_dotnet.sh [ARGS]` | the .NET Avalonia dashboard with no arguments, or the CLI; builds it first if sources changed |
| `tools/host/run_dashboard.sh [PORT]` | serves a temporary dashboard copy with its Git-derived version at `http://127.0.0.1:8000/` |
| `tools/host/run_tests.sh` | every check listed under [Checks](#checks) |

```sh
tools/host/run_python.sh pack --input app.elf --output app.suf2 \
  --key secret/signing-private.pem \
    --product-id 00112233445566778899aabbccddeeff --base 0x10011000
```

With no arguments, `run_dotnet.sh` opens the Avalonia app with the Direct
Dashboard. Supplying CLI arguments runs the existing signed-only .NET packer;
prefixing them with `--cli` makes that choice explicit.

## One conversion contract

- Supply a 16-byte product ID as 32 hexadecimal digits and a P-256 PKCS#8 PEM
  private signing key. CLI tools require the intended execution base; the
  dashboard asks for it only for BIN and infers it for HEX, ELF and ordinary UF2.
- BIN has no address metadata; the supplied base identifies its execution base.
- HEX records and ELF file-backed `PT_LOAD` segments retain their physical
  addresses. The base must match the lowest loaded address. Dashboard UF2 input
  similarly preserves target addresses and rejects unsupported blocks.
- Intel HEX linear addressing (default zero base or type 04) carries across
  64 KiB record boundaries. Type 02 wraps the record offset within its 64 KiB
  segment, not into the next segment. All resulting bytes are retained;
  overlaps and unfilled gaps still fail. Wrapping past the 32-bit address space
  is unsupported and rejected.
- ELF BSS (`memsz - filesz`) is not firmware data and is not copied into the image.
  Entry-point records do not override the execution base.
- Every loaded byte is included. Overlaps are rejected, even identical ones.
- CLI gap filling requires an explicit exclusive end and fill byte.
  The dashboard additionally offers per-file HEX gap filling: the user opts in,
  chooses a fill byte (default 0xFF), and reviews the detected range from the
  lowest loaded address through the last loaded byte. Other sparse inputs fail.
  No silent gap filling, address rebasing or dropping RAM/secondary regions.
- Inputs and the resulting image are limited to 16 MiB; the device can enforce a
  smaller local limit. The selected range must fit 32-bit addresses.
- The output is contiguous firmware with an authenticated manifest, SHA-256
  digest, a low-S P-256 signature and standard SUF2 block framing.

Signatures are randomized, so independently packed files need not be byte-identical.
Their image, signed fields and verification results must agree.
An authentic package is not proof that its address or image suits a device:
the loader still enforces protected local policy.

## Browser boundary

"Upload" means selecting a local file. The dashboard reads firmware and keys
in the browser and downloads the result; no server receives them. It has no
analytics, remote scripts or storage for private keys. However, the page's code
can read the selected key: trust the exact deployed version, and prefer an
offline CLI or protected signer for production. GitHub Pages supplies hosting,
not a trusted signing service.

## Current limits

These are runnable prototypes, not security-reviewed production tools.
CLI encryption is not implemented. Dashboard AES-GCM encryption is experimental,
using direct AES keys and random nonces without the older construction's shared
lifetime accounting. The revised draft instead derives a package key from a
dedicated master key and fresh salt, with implicit block-number nonces and no
shared block-invocation ledger. No host tool implements that replacement.
Its introduction does not fix current random-IV limitations or establish
encrypted-producer conformance; a local counter does not fix the old construction.

Key rotation, certificate trust-chain validation, remote signing, deployment
to devices and GitHub release automation are not part of these packers.

## Checks

```sh
PYTHONPATH=host/python/src python -m unittest discover -s host/python/tests -v
dotnet test host/dotnet/suf2.slnx -c Release
python host/dotnet/selfcheck.py
npm --prefix host/direct test
```

Run these from the repository root, or run `tools/host/run_tests.sh`, which skips
.NET or the dashboard if `dotnet` or `npm` is missing. The interoperability tests build BIN, HEX,
ELF32 and ELF64 packages with each producer, then independently verify the
signature, manifest, image and block framing with Python's crypto library.
They also exercise sparse conversion and wrong-curve rejection.
The [host validation workflow](../.github/workflows/host-validation.yml) runs
the same checks on Linux, macOS and Windows for every pull request. Releases
attach the Python wheel, standalone .NET app/CLI builds and an offline dashboard
archive; see [Releasing SUF2](../docs/deployment/releasing.md).

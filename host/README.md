# Host firmware tools

The host tools include a Python CLI, a .NET Avalonia desktop app with CLI mode,
and a browser dashboard. The .NET desktop UI embeds the same local dashboard
assets as the browser version. Its UI therefore uses the dashboard's region
manifest and optional encryption implementation; the .NET CLI remains an
independent signed-only packer using the earlier contiguous-image profile.
Those two .NET modes do not currently produce the same package format.

The Python and .NET CLI prototypes use the earlier contiguous, signed-only
profile, which the current firmware rejects. The dashboard uses the current
region-table draft and supports optional package encryption. These runnable
prototypes are not proof of full draft conformance or platform assurance. See the
[specification](../docs/spec/suf2-specification.md) and
[prototype support](../docs/status.md) for the contract and implementation
status.

The CLI key tooling derives its earlier opaque signing IDs, while the dashboard
uses provisioning-assigned numeric IDs. CLI product inputs are opaque IDs;
the dashboard uses printable product names. The package profiles are not
interchangeable. Tests cover selected producer and interoperability behavior,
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

## Image conversion

- CLI tools take a product ID as 32 hexadecimal digits; the dashboard takes a
  printable product name. All use a P-256 PKCS#8 PEM private signing key.
  CLI tools require the intended execution base; the
  dashboard asks for it only for BIN and infers it for HEX, ELF and ordinary UF2.
- BIN has no address metadata; the supplied base identifies its execution base.
- HEX records and ELF file-backed `PT_LOAD` segments retain their physical
  addresses. The base must match the lowest loaded address. Dashboard UF2 input
  similarly preserves target addresses and rejects unsupported blocks.
- Intel HEX linear addressing (default zero base or type 04) carries across
  64 KiB record boundaries. Type 02 wraps the record offset within its 64 KiB
  segment, not into the next segment. All resulting bytes are retained;
  overlaps fail. Wrapping past the 32-bit address space
  is unsupported and rejected.
- ELF BSS (`memsz - filesz`) is not firmware data and is not copied into the image.
  Entry-point records do not override the execution base.
- Every loaded byte is included. Overlaps are rejected, even identical ones.
- CLI gap filling requires an explicit exclusive end and fill byte.
  The dashboard additionally offers per-file HEX gap filling: the user opts in,
  chooses a fill byte (default 0xFF), and reviews the detected range from the
  lowest loaded address through the last loaded byte. Without filling, the
  dashboard preserves sparse regions; CLI output requires a contiguous image.
  No silent gap filling, address rebasing or dropping RAM/secondary regions.
- Inputs and the resulting image are limited to 16 MiB; the device can enforce a
  smaller local limit. The selected range must fit 32-bit addresses.
- CLI output signs a contiguous image in its earlier profile. Dashboard output
  signs maximal included regions in the current draft profile. Gaps are not
  silently included in either output.

Signatures are randomized, so independently packed files need not be byte-identical.
Within the same profile, their image, signed fields and verification results
must agree; this does not make the earlier CLI profile interchangeable with the
dashboard profile.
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
CLI encryption is not implemented. Dashboard encryption uses the current
[cryptographic construction](../docs/spec/suf2-specification.md#7-cryptographic-construction):
a dedicated master key and fresh salt, not the legacy direct-AES fixture.
No encrypted-producer conformance is claimed; deployment-specific salt-collision
risk and key provisioning still need assessment.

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
.NET or the dashboard if `dotnet` or `npm` is missing. CLI interoperability checks
build BIN, HEX, ELF32 and ELF64 packages with Python and .NET, then independently
verify their earlier profile with Python's crypto library. Dashboard tests
exercise its current profile separately, including sparse conversion and
encryption. The firmware native suite also checks a dashboard-generated
encrypted fixture when Node is available.
The [host validation workflow](../.github/workflows/host-validation.yml) runs
the same checks on Linux, macOS and Windows for every pull request. Releases
attach the Python wheel, standalone .NET app/CLI builds and an offline dashboard
archive; see [Releasing SUF2](../docs/deployment/releasing.md).

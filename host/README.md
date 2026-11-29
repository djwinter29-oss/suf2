# Host firmware tools

SUF2 has three host applications with the same signed-only package contract:

These prototypes use earlier contiguous-image drafts:
one 256-byte manifest, a 68-byte transport header in every block, and addressed
256-byte image chunks, with flags 0 and a plaintext manifest. All current
packers use standard UF2 first magic `0x0A324655`, not the draft's `SUF2` magic. The revised
[specification](../docs/spec/suf2-specification.md#13-open-items) requires
target MCU family IDs, unsigned 32-bit signing/master-key IDs, a 44-byte header with
a repeated package salt, HKDF-derived keys and implicit block-number nonces,
variable image chunks up to 432 bytes, image flags 8/9 and manifest flags 10/11,
manifest zero/images 1 ... N, a fixed-width 12-byte product name,
informational timestamp/creator metadata, signed familyID/security_version and a 160-to-280-byte table of
one to four region starts/lengths/raw digests. Boot uses that table without
retaining transport chunk boundaries. Counts are bounded by protected R_max,
encrypted key IDs are nonzero and receivers cache one package-key derivation
per encrypted session; rollback enforcement remains out of scope. No packer has migrated. Dashboard
encryption uses earlier contiguous flags 2/3, not the region-table profile.
Current key tooling still derives 16-byte signing IDs and uses opaque 16-byte
AES IDs; it does not implement the draft's assigned integer selectors.
Product inputs remain opaque 16-byte IDs entered as 32 hexadecimal digits,
not the draft's printable ASCII names.
Compatibility tests cover the earlier producer contracts, not region-table
conformance or the complete receiver/platform catalogue.

| Application | Use |
| --- | --- |
| [python/](python/) | Python CLI for build scripts and automation |
| [dotnet/](dotnet/) | .NET CLI; no UI |
| [direct/](direct/) | Static browser dashboard, deployable to GitHub Pages |
| [../secret/](../secret/README.md) | Published development-only signing and AES keys |
| [../tools/keys/](../tools/keys/README.md) | Optional local test-key generation |

All three pack BIN, Intel HEX and little-endian ELF32/ELF64 into the previous
draft SUF2 layout by default. The dashboard additionally offers experimental
earlier per-block encrypted output, which current firmware rejects, and ordinary UF2 input.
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
| `tools/host/run_dotnet.sh ARGS` | the .NET CLI; builds it first if the sources changed |
| `tools/host/run_dashboard.sh [PORT]` | serves the dashboard at `http://127.0.0.1:8000/` |
| `tools/host/run_tests.sh` | every check listed under [Checks](#checks) |

```sh
tools/host/run_python.sh pack --input app.elf --output app.suf2 \
  --key secret/signing-private.pem \
    --product-id 00112233445566778899aabbccddeeff --base 0x10011000
```

`run_dotnet.sh` takes the same arguments.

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
dotnet build host/dotnet -c Release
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
attach the Python wheel, standalone .NET builds and an offline dashboard
archive; see [Releasing SUF2](../docs/deployment/releasing.md).

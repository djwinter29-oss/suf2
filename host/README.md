# Host firmware tools

SUF2 has three host applications with the same signed-only package contract:

> **Draft mismatch:** these prototypes implement the previous separate-manifest,
> 256-byte-chunk layout, with an independent format-version field and two image
> digests. They have not migrated to the revised
> [single-manifest specification](../docs/spec/suf2-specification.md).
> Their tests establish compatibility with each other, not conformance to that
> revised design.

| Application | Use |
| --- | --- |
| [python/](python/) | Python CLI for build scripts and automation |
| [dotnet/](dotnet/) | .NET CLI; no UI |
| [dashboard/](dashboard/) | Static browser dashboard, deployable to GitHub Pages |
| [shared/](shared/) | Cross-producer contract tests |
| [../secret/](../secret/README.md) | Published development-only signing and AES keys |
| [../tools/keys/](../tools/keys/README.md) | Optional local test-key generation |

All three pack BIN, Intel HEX and little-endian ELF32/ELF64 into their previous
draft SUF2 layout. Authentication is mandatory.
No tool offers an unsigned option.

Open the [public dashboard](https://djwinter29-oss.github.io/suf2/) to try
browser packing with a development signing key that you provide locally.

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

- Supply a 16-byte product ID as 32 hexadecimal digits, the intended execution
  base, and a P-256 PKCS#8 PEM private signing key.
- BIN has no address metadata; the supplied base identifies its execution base.
- HEX records and ELF file-backed `PT_LOAD` segments retain their physical
  addresses. The base must match the lowest loaded address.
- ELF BSS (`memsz - filesz`) is not firmware data and is not copied into the image.
  Entry-point records do not override the execution base.
- Every loaded byte is included. Overlaps are rejected, even identical ones.
- Gaps require an explicit exclusive end and fill byte. No automatic gap filling,
  address rebasing or dropping RAM/secondary regions.
- Inputs and the resulting image are limited to 16 MiB; the device can enforce a
  smaller local limit. The selected range must fit 32-bit addresses.
- The output is contiguous firmware with an authenticated manifest, SHA-256
  digests, a low-S P-256 signature and standard SUF2 block framing.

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
Optional AES-GCM encryption is deliberately not implemented yet. The draft
requires a lifetime invocation budget shared across every producer using an
AES key; independent CLI processes and a static website cannot enforce that
without a defined shared signing/provisioning service. Do not claim full
encrypted-producer conformance or add a local counter as a substitute.

Key rotation, certificate trust-chain validation, remote signing, deployment
to devices and GitHub release automation are not part of these packers.

## Checks

```sh
PYTHONPATH=host/python/src python -m unittest discover -s host/python/tests -v
dotnet build host/dotnet -c Release
python host/dotnet/selfcheck.py
npm --prefix host/dashboard test
PYTHONPATH=host/python/src python -m unittest discover -s host/shared/tests -v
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

# Host firmware tools

The host tools include a Python CLI, a .NET Avalonia desktop app with CLI mode,
and a browser dashboard. The .NET desktop UI embeds the same local dashboard
assets as the browser version. Its UI therefore uses the dashboard's region
manifest and optional encryption implementation. The .NET CLI is an independent
implementation of the same current region-table profile.

The Python CLI, .NET CLI and dashboard support optional package encryption.
The [specification](../docs/spec/suf2-specification.md) defines the contract;
[support and validation](../docs/project/support-and-validation.md) records implementation compatibility,
evidence and release availability.

All three packers use provisioned numeric key IDs and printable product
names. Tests cover selected producer and interoperability behavior,
not the complete receiver/platform catalogue.

| Application | Use |
| --- | --- |
| [python/](python/) | Python CLI for build scripts and automation |
| [dotnet/](dotnet/) | Avalonia desktop app using the Direct Dashboard, plus its existing .NET CLI |
| [direct/](direct/) | Static browser dashboard, deployable to GitHub Pages |
| [../secret/](../secret/README.md) | Published development-only signing and AES keys |

Python and the .NET CLI accept BIN, Intel HEX and little-endian ELF32/ELF64;
all produce the current profile. The dashboard also accepts ordinary UF2 input.
Authentication is mandatory; no tool offers an unsigned option.

Use the [local dashboard launcher](#running-from-the-source-tree) to try
browser packing with the bundled public demo signing key, or select your own
key locally. The root README links to the hosted dashboard when it is
available.

## Running from the source tree

Each script works from any directory and needs no install step:

| Script | Runs |
| --- | --- |
| `tools/host/run_python.sh ARGS` | the Python CLI (needs the `cryptography` package) |
| `tools/host/run_dotnet.sh [ARGS]` | the .NET Avalonia dashboard with no arguments, or the CLI; runs an incremental MSBuild build first |
| `tools/host/run_dashboard.sh [PORT]` | serves a temporary dashboard copy with its Git-derived version at `http://127.0.0.1:8000/` |
| `tests/runner/run_host_tests.sh` | every check listed under [Checks](#checks) |

## Shared CLI syntax

The [common CLI user guide](command-line-guide.md) owns Python/.NET commands, options, defaults,
packaging examples, encryption and build/CI behavior.
Both CLIs also provide [local test-key generation](command-line-guide.md#generate-local-test-keys)
with `suf2 keygen --output DIRECTORY`.
Runtime installation details remain in the [Python](python/README.md) and
[.NET](dotnet/README.md#use-the-standalone-application)
READMEs.

## Image conversion

All producers preserve included addresses and sparse regions without silent
rebasing, gap filling or discarded loaded bytes. See the
[CLI conversion rules](command-line-guide.md#input-conversion-and-address-policy) or the
[dashboard guide](direct/README.md#build-a-package) for accepted inputs,
explicit filling and implementation limits.

Signatures are randomized, so independently packed files need not be byte-identical.
Within the same profile, their image, signed fields and verification results
must agree. Current tools do not preserve compatibility with their earlier
unpublished package profiles.
An authentic package is not proof that its address or image suits a device:
the loader still enforces protected local policy.

## Browser boundary

"Upload" means selecting a local file. The dashboard reads firmware and keys
in the browser and downloads the result; no server receives them. It has no
analytics, remote scripts or storage for private keys. However, the page's code
can read the selected key: trust the exact deployed version, and prefer an
offline CLI or protected signer for production. GitHub Pages supplies hosting,
not a trusted signing service.

## Security and qualification boundaries

All producers support optional transit encryption using the current
[cryptographic construction](../docs/spec/suf2-specification.md#7-cryptographic-construction):
a dedicated master key and fresh salt.
No encrypted-producer conformance is claimed; deployment-specific salt-collision
risk and key provisioning still need assessment. These details do not establish
full format conformance or platform assurance; see
[support and validation](../docs/project/support-and-validation.md).

Key rotation, certificate trust-chain validation, remote signing, deployment
to devices and GitHub release automation are not part of these packers.

## Checks

```sh
PYTHONPATH=host/python/src python -m unittest discover -s host/python/tests -v
dotnet test host/dotnet/suf2.slnx -c Release
python tests/host/check_cli_interop.py --dashboard --report build/tests-host/functional-report.json
npm --prefix host/direct run checks
npm --prefix host/direct test
```

Run these from the repository root, or run `tests/runner/run_host_tests.sh`, which skips
.NET or the dashboard if required tools are missing. The shared functional
checks exercise the same known BIN, HEX, ELF32/64 and UF2 inputs through both
CLIs and the dashboard core under Node. They independently check signed
metadata, decrypt output and verify signatures with OpenSSL. An optional
native verifier also checks packages through the portable receiver.
See the [host functional test plan](../docs/tests/host-functional-test-plan.md)
for applicability differences, strict execution and dated result records.
Dashboard unit tests additionally exercise browser flows.
The firmware native suite verifies Python CLI output in all supported encryption
modes and checks frozen dashboard-generated fixtures; it does not install or boot images.
The [host validation workflow](../.github/workflows/host-validation.yml) runs
the same checks on Linux, macOS and Windows for every pull request. Releases
attach the Python wheel, standalone .NET app/CLI builds and an offline dashboard
archive; see [Releasing SUF2](../docs/deployment/releasing.md).

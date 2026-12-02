# .NET desktop app and CLI

Choose how to package firmware:

- **Desktop app:** run `suf2` without arguments to open the package builder.
- **Command line:** pass CLI arguments, or use `--cli` as an explicit prefix.

The .NET desktop app and CLI create signed packages for the current SUF2
profile, with support for sparse regions and optional transit encryption.
Neither sets device policy or provisions product keys.

The desktop app uses native Avalonia controls and the same C# packer path as
the CLI. It has no WebView, browser runtime, JavaScript bundle, or dependency on
the separate `host/direct` project. For CLI commands, supported inputs,
signing and encryption, see the shared
[CLI user guide](../command-line-guide.md).

The desktop form accepts one firmware image. Only BIN input asks for an execution
base address; HEX, ELF and ordinary UF2 retain their embedded addresses. Gap filling
is available through the CLI, not the desktop form. Product and creator metadata
are separate from signing credentials, and encryption key fields appear only when
encryption is enabled. The timestamp is set to the current UTC time at build time;
family ID and security version remain explicit target-specific settings.
The product section starts with the UF2 family ID and ends with the optional
creator. Signing and encryption each pair a key-file picker with an ID dropdown
from 1 to 10, defaulting to 1. Select the ID provisioned for that key on the
receiver; choosing a file does not infer its ID. This desktop convenience does
not restrict the CLI or public API's supported key IDs.

The desktop validates key files after browsing or leaving a key-path field,
and again before building. Invalid files are highlighted with an explanation
and block building until corrected. Signing requires an unencrypted PKCS#8
P-256 private-key PEM; encryption requires the current SUF2 AES-256 master-key
PEM bundle. Encryption keys are ignored when encryption is disabled.
Validation disposes imported keys immediately and does not cache key material.
It checks the file and key format, not whether the receiver trusts the selected
key ID. The packer independently loads and checks the files again when building.
After repairing a key file in place, choose **Recheck keys** to reload the
signing key and any active encryption key without changing their paths.
Field errors stay beside the keys; the footer shows remaining key problems
or the current operation's status. Explicit operation failures take precedence
over the key-correction reminder without clearing individual key errors.

Choose **Build signed package** to create the package in memory and open its
details window. Review its signed metadata, encryption mode, image addresses
and sizes, then choose **Save as...**. The builder does not ask for an output
path or write an output file before this step. Saving writes the exact built
bytes without loading keys, rebuilding or signing again. Existing files are
never overwritten; choose a different filename to retry. Closing the details
window discards its in-memory package, but leaves any saved copies intact.
The builder blocks closing during a build or explicit key recheck. The details
window blocks closing and starting another save throughout the file dialog
and write, so completion and failure cleanup can finish. Cancelling the dialog
leaves the package available for another save attempt.

## Project layout

The solution separates reusable package processing from the executable's UI,
CLI and shared build workflow:

```text
src/
  Suf2.App/
    Building/       Shared form fields, typed requests, build service and results
    Cli/            Command parsing, help and development-key generation
    Desktop/        Native Avalonia application, builder/details windows and assets
      Styles/       Shared builder and package-details styles
    Diagnostics/    Shared operation-error handling
    Platform/       Windows console integration
  Suf2.Core/
    Api/            Public image, key, metadata and packing API
    Input/          Format readers and region normalization
    Keys/           Bounded PEM loading and key-specific parsing
    Packaging/      Manifest signing, encryption and package writing
    WireFormat/     Internal block framing and manifest-layout definitions
tests/
  Suf2.App.Tests/    Mirrors application features; includes headless UI tests
  Suf2.Core.Tests/   Mirrors core internals
  Suf2.Api.Tests/    Public API consumer tests with only a Core reference
```

The app's assembly and executable remain named `suf2`; its internal namespaces
use `Suf2.App` to distinguish application workflows from core packaging.
Within `Desktop/`, `Suf2Application.axaml` owns lifecycle startup and includes
`Styles/SharedTheme.axaml`; `FirmwareBuilderWindow.axaml` defines the
package-builder window, and `PackageDetailsWindow.axaml` owns package inspection
and saving. Each window has a matching `.axaml.cs` code-behind file and uses
Avalonia-generated named-control references rather than runtime string lookups.
The app uses only the core's public API. The core has no Avalonia dependency
and grants internal access only to its own focused tests.
`Suf2PackageMetadata` validates signed text fields and the signing-key ID at
the public boundary. The app passes this metadata directly into packing
options. The existing scalar constructor and metadata initializers remain
supported; explicit initializers override supplied metadata and are validated
again before packing. The app parses form/CLI text once into typed build
requests; packaging independently checks public API inputs, including the
named P-256 signing curve, before writing output.
Key-specific PEM parsers share bounded ASCII loading, but retain their
different accepted PEM encodings and clear transient key buffers.

`Directory.Build.props` owns shared compiler settings; `Directory.Packages.props`
owns package versions. The test-specific props file owns the common test runner
dependencies, so the three test projects only declare their distinct references.

`Suf2.Core` exposes an initial typed API for reading images, loading keys,
packing to a caller-owned stream or returning package bytes, and writing to a
new exclusive file. Invalid encryption options are rejected before merging
image regions or allocating the buffered package output. The stream API leaves
stream ownership and flushing to its caller; `WriteExclusive` retains the CLI's
no-overwrite behavior.
For build-first workflows, `Suf2Packer.Build(options)` returns a completed
`Suf2Package`. Its `Data` view contains the signed package bytes, and its
`WriteExclusive(path)` method saves them after the signing and master keys
have been disposed. The CLI continues streaming directly to its required
output path.
`FirmwareImageReader.Load(path)` infers the base address for HEX, ELF and UF2;
BIN input requires the overload with an explicit base address. Passing a base
for an addressed image checks that it matches the lowest loaded address.
The key generator creates new Windows output directories with access limited
to the current user, SYSTEM and Administrators, and rejects existing output
directories that grant access to other accounts.
Loaded image data is limited to 16 MiB. Intel HEX and ELF input containers
are limited to 64 MiB each; ordinary UF2 input containers are limited to
32 MiB. These are implementation limits, separate from the package wire format.
UF2 conversion checks container length before reading its contents, and
rejects excessive loaded bytes, overlaps and excessive region counts before
allocating merged image buffers.
Intel HEX decoding reuses bounded line and record buffers instead of allocating
strings and decoded arrays for every record.

```csharp
using Suf2;

using var signingKey = Suf2KeyReader.LoadSigningKey("signing-key.pem");
var regions = FirmwareImageReader.Load("firmware.bin", baseAddress: 0x08000000);
var metadata = new Suf2PackageMetadata("product", creator: "", signingKeyId: 1,
    timestamp: 0, securityVersion: 0, familyId: 0x12345678);
var options = new Suf2PackOptions(regions, metadata, signingKey);
Suf2Packer.WriteExclusive("firmware.suf2", options);
```

The caller owns and must dispose the signing key. If supplying a master key,
the caller is responsible for protecting and clearing its source buffer and
must not mutate it during packing. `FirmwareRegion` copies input bytes. Treat
its `ReadOnlyMemory<byte>` view and the completed package's `Data` view as
immutable; .NET does not make their backing arrays inaccessible to deliberate
low-level access.

The desktop/CLI executable and core library are not currently published to
NuGet. The public API is being kept small and dependency-light with that
possible future package in mind, but should be treated as evolving until a
package and its compatibility policy are intentionally established.

## Build and run

To build from source, run these commands from the repository root with .NET
SDK 10. The desktop app uses Avalonia's native platform backends and does not
require a WebView or browser runtime.

```sh
dotnet build host/dotnet/suf2.slnx -c Release
dotnet run --project host/dotnet/src/Suf2.App/Suf2.App.csproj -c Release
dotnet run --project host/dotnet/src/Suf2.App/Suf2.App.csproj -c Release -- --cli --help
```

The `--` separates `dotnet run` options from app arguments.

Standalone releases are available for Linux x64, Windows x64 and macOS on
Apple Silicon. Download the archive for your computer from
[GitHub Releases](https://github.com/djwinter29-oss/suf2/releases), extract it,
and run the executable from the extracted folder:

```sh
./suf2
./suf2 --cli --help
```

In Windows PowerShell, run `.\suf2.exe` to open the desktop app without a
background console window. For CLI use, run `.\suf2.exe --cli --help | Out-Host`;
the pipeline waits for this Windows GUI executable to finish. CLI mode reuses
the calling console and preserves redirected output; it never creates a console
window. Self-contained release builds do not need the .NET SDK.

## Checks

Run the .NET test suite from the repository root:

```sh
dotnet test host/dotnet/suf2.slnx -c Release
```

The headless desktop tests exercise Browse and Save button handlers with
per-window storage-provider fakes, including cancellation, non-local selections
and selected-item disposal. They do not open native operating-system dialogs.
Only the app test project enables Avalonia's unstable-API opt-in, required to
implement its storage interfaces; the production projects do not enable it.
HEX import tests check decoded bytes and enforce a cumulative managed-allocation
budget for representative images; this is not a peak-memory measurement.

To compare the .NET and Python CLIs, install Python 3, `cryptography` and
OpenSSL, then run:

```sh
python3 tests/host/check_cli_interop.py
```

The [interoperability check](../../tests/host/check_cli_interop.py) compares
both CLIs on shared BIN, HEX, ELF and UF2 cases, checks command behavior and key
generation, and independently verifies signatures and encrypted output. For
an additional check with the portable C receiver, provide a verifier built
for at least eight regions:

```sh
python3 tests/host/check_cli_interop.py \
  --verifier build/validation/firmware-fuzz/native/suf2_verify_package
```

These checks do not install firmware or execute board boot code. Temporary
test keys and packages are kept under ignored `build/cli-interop/` and removed
after each run.


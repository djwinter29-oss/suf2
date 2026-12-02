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

## Project layout

The desktop app and CLI remain one executable. Reusable implementation code is
isolated in `suf2.Core/`; the app-specific code is organized under `suf2/`:

- `suf2.Core/Input/Formats/`: BIN, Intel HEX, ELF and UF2 readers.
- `suf2.Core/Input/Regions/`: shared image regions, normalization, gap filling and limits.
- `suf2.Core/Keys/`: signing/master-key file readers.
- `suf2.Core/Packaging/`: manifest signing, block encoding and the SUF2 package writer.
- `suf2.Core/Format/`: ordinary UF2 and SUF2 block framing constants.
- `suf2.Core/Api/`: documented public image, key and packing API.
- `suf2/Cli/`: command routing, help text and `pack`/`keygen` argument parsing.
- `suf2/Packaging/`: shared typed package-build request and service used by the CLI and desktop UI.
- `suf2/Cli/Keygen/`: local development-key generation.
- `suf2/Desktop/`: the Avalonia app and displayed version.
- `suf2/Desktop/Assets/`: the native app icon.

The core project has no Avalonia dependency. The app references it.
`suf2.Core.Tests/` tests core internals, `suf2.Host.Tests/` tests CLI and
desktop behavior, and `suf2.Api.Tests/` references only the public core
project to exercise its consumer-facing API boundary.
`Suf2.Core` exposes an initial typed API for reading images, loading keys,
packing to a caller-owned stream or returning package bytes, and writing to a
new exclusive file. The stream API leaves stream ownership and flushing to its
caller; `WriteExclusive` retains the CLI's no-overwrite behavior.
`FirmwareImageReader.Load(path)` infers the base address for HEX, ELF and UF2;
BIN input requires the overload with an explicit base address. Passing a base
for an addressed image checks that it matches the lowest loaded address.
The key generator creates new Windows output directories with access limited
to the current user, SYSTEM and Administrators, and rejects existing output
directories that grant access to other accounts.
Loaded image data is limited to 16 MiB. Intel HEX and ELF input containers
are limited to 64 MiB each; ordinary UF2 input containers are limited to
32 MiB. These are implementation limits, separate from the package wire format.

```csharp
using Suf2;

using var signingKey = Suf2KeyReader.LoadSigningKey("signing-key.pem");
var regions = FirmwareImageReader.Load("firmware.bin", baseAddress: 0x08000000);
var options = new Suf2PackOptions(regions, "product", signingKeyId: 1,
    familyId: 0x12345678, signingKey: signingKey);
Suf2Packer.WriteExclusive("firmware.suf2", options);
```

The caller owns and must dispose the signing key. If supplying a master key,
the caller is responsible for protecting and clearing its source buffer and
must not mutate it during packing. `FirmwareRegion` copies input bytes; its
`ReadOnlyMemory<byte>` view should be treated as immutable, though .NET does
not make the backing array inaccessible to deliberate low-level access.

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
dotnet run --project host/dotnet/suf2/suf2.csproj -c Release
dotnet run --project host/dotnet/suf2/suf2.csproj -c Release -- --cli --help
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

In Windows PowerShell, run `.\suf2.exe` to open the desktop app or
`.\suf2.exe --cli --help` to use the CLI. Self-contained release builds do not
need the .NET SDK.

## Checks

Run the .NET test suite from the repository root:

```sh
dotnet test host/dotnet/suf2.slnx -c Release
```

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


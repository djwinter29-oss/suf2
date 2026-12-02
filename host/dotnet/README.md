# .NET desktop app and CLI

Choose how to package firmware:

- **Desktop app:** run `suf2` without arguments to open the package builder.
- **Command line:** pass CLI arguments, or use `--cli` as an explicit prefix.

The desktop app uses the Direct Dashboard package builder. The separate .NET
CLI and desktop app both create signed packages for the current SUF2 draft
profile, with support for sparse regions and optional transit encryption.
Neither sets device policy or provisions product keys.

The desktop app bundles its dashboard assets and serves them locally; it does
not fetch scripts or assets from the network. For CLI commands, supported
inputs, signing and encryption, see the shared
[CLI user guide](../command-line-guide.md).

## Project layout

The desktop app and CLI remain one executable, organized by folder under `suf2/`:

- `Cli/`: command routing, help text and `pack`/`keygen` argument parsing.
- `Input/`: BIN, Intel HEX, ELF and UF2 readers, image normalization and limits.
- `Output/`: manifest signing, block encoding and the SUF2 package writer.
- `Keys/`: key generation and signing/master-key file readers.
- `Desktop/`: the Avalonia app, the local dashboard server and the displayed version.

`Input/`, `Output/` and `Keys/` take plain parameters and do not depend on `Cli/`.
`suf2/` itself keeps only the entry point and launch-mode selection.
Tests mirror these folders under `suf2.Tests/`.

## Build and run

To build from source, run these commands from the repository root with .NET
SDK 10. On Linux, the desktop app needs WPE WebKit or WebKitGTK. On Debian 13,
install `libwpewebkit-2.0-1`, or install WebKitGTK with
`libgtk-3-0 libwebkit2gtk-4.1-0 libsoup-3.0-0`. Windows uses WebView2; macOS
uses the system WKWebView.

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
need the .NET SDK; the desktop app still needs its platform's WebView
dependencies.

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


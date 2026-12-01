# .NET SUF2 desktop app and CLI

The `suf2/` project is one executable with two launch modes. With no arguments,
it opens an Avalonia desktop window containing the existing Direct Dashboard.
The dashboard assets are bundled with the app and served from a loopback-only
local server; it does not load scripts or assets from the network. Any
arguments select the .NET CLI, and `--cli` can be used as an explicit
prefix. See the common [CLI user guide](../../docs/cli.md) for commands, options, image
conversion, signing, encryption and build/CI usage.

The Avalonia UI uses the Direct Dashboard package builder. The independent
.NET CLI now targets the same current draft profile as Python, the dashboard
and firmware, including sparse regions and optional transit encryption.
Neither mode implements device policy or product key provisioning.

## Build and run

Build from the repository root with .NET SDK 10. On Linux, the desktop
Avalonia WebView needs WPE WebKit or WebKitGTK.
For Debian 13, install `libwpewebkit-2.0-1`; alternatively WebKitGTK can be
installed with `libgtk-3-0 libwebkit2gtk-4.1-0 libsoup-3.0-0`. Windows uses
WebView2, and macOS uses the system WKWebView.

```sh
dotnet build host/dotnet/suf2.slnx -c Release
dotnet run --project host/dotnet/suf2/suf2.csproj -c Release
dotnet run --project host/dotnet/suf2/suf2.csproj -c Release -- --cli --help
```

The `--` separates `dotnet run` options from app arguments. For a standalone
build, invoke the executable directly:

```sh
./suf2 --cli --help
```

On Windows PowerShell, use `.\suf2.exe --cli --help` instead. Standalone
self-contained builds do not require the .NET SDK; desktop system-library
requirements still apply.

Release archives include SUF2's license and full dependency license texts and
notices. For local distribution, follow the
[notice-generation step](../../docs/deployment/releasing.md#publication-procedure)
after publishing and before archiving.

## Checks

The solution contains the app under `suf2/` and focused tests under `tests/`.
Run both with:

```sh
dotnet test host/dotnet/suf2.slnx -c Release
```

Independent wire-format and Python CLI interoperability checks (Python 3,
`cryptography` and OpenSSL required):

```sh
python3 host/dotnet/selfcheck.py
```

The selfcheck runs both CLIs against the same BIN/HEX/ELF cases and checks exact
signed metadata, plaintext addresses, fragmentation, canonical transport,
low-S signatures and all three encryption modes. It also checks identical help,
explicit CLI prefixes, argument errors and success summaries between runtimes.
Signatures are independently verified with OpenSSL; Python's crypto library
decrypts .NET output.
It can additionally check both producers with the portable C receiver:

```sh
python3 host/dotnet/selfcheck.py \
  --verifier build/validation/firmware-fuzz/native/suf2_verify_package
```

That optional verifier must be built for at least eight regions. Checks do not
install firmware or execute board boot code. Temporary test keys and packages
are removed from ignored `build/dotnet-checks/` after each run.


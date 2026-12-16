# .NET host tools

The .NET host provides the `Suf2.Core` packaging library and a standalone
`suf2` application with both a native desktop builder and a command-line
interface. The SUF2 package format is stable; these tools are prototypes and
have not undergone independent security review.

## Use the standalone application

Download a release archive for your platform from
[GitHub Releases](https://github.com/djwinter29-oss/suf2/releases). The app
does not require the .NET SDK when using a self-contained release.

With the executable in your working directory:

```sh
./suf2
./suf2 --cli --help
```

On Windows PowerShell, use `.\suf2.exe`. Starting without arguments opens the
desktop builder; CLI commands use the same C# packer. See the
[shared CLI guide](../command-line-guide.md) for command options, input rules,
and key handling.

## Build and test from source

From the repository root:

```sh
dotnet test host/dotnet/suf2.slnx -c Release
dotnet run --project host/dotnet/src/Suf2.App -- --cli --help
```

The solution targets .NET 10. Its app uses Avalonia; `Suf2.Core` has no
desktop or browser dependency.

## Measure local performance

Run the dependency-free benchmark utility from the repository root:

```sh
dotnet run -c Release --project host/dotnet/benchmarks/Suf2.Performance -- --iterations 21 --size-mib 1
# Maximum supported image size, including exclusive file writes:
dotnet run -c Release --project host/dotnet/benchmarks/Suf2.Performance -- --iterations 5 --size-mib 16
```

It reports warm-cache import, package-build, and exclusive file-write medians,
payload throughput, and managed allocations. Exclusive file-write timings
include flushing the package to disk. Results are exploratory and
machine-specific; they are not CI thresholds or hardware qualification.

## Use the library

Install the NuGet package with `dotnet add package Suf2.Core`. The
[Suf2.Core package guide](src/Suf2.Core/README.md) documents the public API,
input formats, limits, and package-writing workflows.

For current implementation status and assurance limits, see
[Support and validation](../../docs/project/support-and-validation.md). A
successful package build does not prove that a particular receiver will
accept or safely install the package.

## License

The host tools are licensed under [BSD-3-Clause](../../LICENSE).

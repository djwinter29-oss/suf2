# Suf2.Core package

Create authenticated SUF2 firmware packages from .NET.

`Suf2.Core` reads firmware images, preserves their execution addresses, and
produces signed `.suf2` packages with optional transit encryption. Use it in
build tools, desktop applications or local packaging pipelines. The library
has no Avalonia or browser dependency.

> SUF2 is a draft profile and this library is prototype software. It has not
> undergone independent security review. Use a compatible SUF2 receiver;
> ordinary UF2 loaders cannot install these packages.

## Install

Targets **.NET 10** (`net10.0`).

```sh
dotnet add package Suf2.Core
```

For prerelease versions, add `--prerelease`. Pin the package version in
reproducible builds and check receiver compatibility before upgrading.

The public API uses the `Suf2` namespace.
Core and the standalone .NET app share the same versioning scheme; this
package contains only the library.

## Create your first package

You need:

- A firmware image.
- An unencrypted PKCS#8 P-256 private-key PEM, with the matching public key
  trusted by the receiver under your chosen signing-key ID.
- The product, UF2 family ID and execution address expected by that receiver.

Replace the example addresses, identifiers and filenames with your target's
settings. For local test-key generation, see the
[CLI user guide](https://github.com/djwinter29-oss/suf2/blob/main/host/command-line-guide.md#generate-local-test-keys).
Development keys must not be used for products.

```csharp
using Suf2;

using var signingKey = Suf2KeyReader.LoadSigningKey("signing-private.pem");

var regions = FirmwareImageReader.Load(
    "firmware.bin",
    baseAddress: 0x08000000);

var metadata = new Suf2PackageMetadata(
    productName: "my-product",
    creator: "build",
    signingKeyId: 1,
    timestamp: (ulong)DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
    securityVersion: 0,
    familyId: 0x12345678);

var options = new Suf2PackOptions(regions, metadata, signingKey);

Suf2Packer.WriteExclusive("firmware.suf2", options);
```

`WriteExclusive` creates a new file and refuses to overwrite an existing one.
A successful build does not prove that a particular device will accept the
package: its trusted keys, product policy, memory ranges and receiver limits
must also match. Setting a security version does not itself enforce rollback
protection.

## Read firmware images

The filename extension selects the input format:

| Input | Address handling |
| --- | --- |
| BIN | Requires an explicit execution base address. |
| Intel HEX | Preserves the addresses encoded in the image. |
| ELF | Uses physical addresses and file bytes from loadable segments; BSS is not image data. |
| Ordinary main-flash UF2 | Preserves block addresses; SUF2 packages are not accepted as input. |

For an addressed image, omit the base address:

```csharp
var regions = FirmwareImageReader.Load("firmware.hex");
```

Adjacent ranges are merged and overlaps are rejected. Gaps remain gaps unless
you explicitly request filling. Supplying a base address for HEX, ELF or UF2
checks that it equals the lowest loaded address; it does not rebase the image.

To fill an explicitly selected range, supply both an exclusive end address
and a fill byte:

```csharp
var regions = FirmwareImageReader.Load(
    "firmware.hex",
    baseAddress: 0x08000000,
    end: 0x08010000,
    fill: 0xff);
```

A selected range that would discard loaded bytes is rejected. If your firmware
is already in memory, supply `FirmwareRegion` objects directly to
`Suf2PackOptions`; each region copies its input bytes.

Current library limits are **16 MiB of loaded image data** and **1,024 normalized
regions**. HEX and ELF containers may be up to 64 MiB; ordinary UF2 containers
may be up to 32 MiB. These are implementation limits, not package-format limits.

## Choose an output workflow

| API | Use it when |
| --- | --- |
| `Suf2Packer.WriteExclusive(path, options)` | You want to write directly to a new file without buffering the complete package. |
| `Suf2Packer.WriteTo(stream, options)` | You own the destination stream. The library writes at its current position and does not close or flush it. |
| `Suf2Packer.Build(options)` | You need a completed `Suf2Package` for review, transport or later saving. |
| `Suf2Packer.Pack(options)` | You need the complete package as a `byte[]`. |

A completed package no longer needs the signing or encryption keys. Using the
`regions` and `metadata` from the first example:

```csharp
Suf2Package package;
using (var key = Suf2KeyReader.LoadSigningKey("signing-private.pem"))
{
    package = Suf2Packer.Build(new Suf2PackOptions(regions, metadata, key));
}

Console.WriteLine($"Package size: {package.Data.Length} bytes");
package.WriteExclusive("reviewed-firmware.suf2");
```

Saving a completed package writes its exact bytes without signing again.
Treat `package.Data` and `FirmwareRegion.Data` as immutable views.

## Add transit encryption

Signing is always required. To encrypt a package, also supply a SUF2 AES-256
master-key PEM bundle and its receiver-provisioned, nonzero key ID.

Using the `regions`, `metadata` and live `signingKey` from the first example:

```csharp
using var masterKey = Suf2KeyReader.LoadMasterKey("master-key.pem");

var encryptedOptions = new Suf2PackOptions(regions, metadata, signingKey)
{
    Encryption = Suf2EncryptionMode.All,
    MasterKey = masterKey,
    MasterKeyId = 1
};

Suf2Packer.WriteExclusive("firmware-encrypted.suf2", encryptedOptions);
```

Choose `Suf2EncryptionMode.Firmware` to encrypt firmware while keeping the
signed manifest readable, or `All` to encrypt both. `None` is the default;
do not supply master-key options when encryption is disabled.

Encryption protects package contents in transit. It does not configure device
flash encryption, provision trusted keys or enforce boot policy. See the
[security design](https://github.com/djwinter29-oss/suf2/blob/main/docs/security/security-design.md)
for the protection model and platform responsibilities.

## Key ownership and errors

- Dispose signing keys and `Suf2MasterKey` instances after packing, using
  `using` statements. Keep them alive until the pack operation returns.
- Signing-key files must use unencrypted PKCS#8 `PRIVATE KEY` PEM.
  Public-key, SEC1 and encrypted private-key PEM files are not accepted by
  `LoadSigningKey`.
- If constructing `Suf2MasterKey` from your own key bytes, the constructor
  copies them. Clear your original buffer when it is no longer needed;
  disposing the key clears the library's copy.
- Protect private and master-key files. Never commit production keys or use
  the repository's intentionally public test keys for products.

Malformed images, unsupported keys and inconsistent options throw validation
or cryptographic exceptions. File-access failures, including an existing
output path, throw file-system exceptions. Handle these at your application's
boundary without logging private-key or master-key material.

If `WriteTo` fails, the caller-owned stream may contain partial package bytes;
discard that output. Exclusive-file writes attempt to remove incomplete files
they created. If that cleanup also fails, the reported `IOException` retains
both failures in its inner exception.

## Desktop and command-line tools

The NuGet library does not install a desktop app or CLI. For a ready-to-run
tool, download the separate standalone application from
[GitHub Releases](https://github.com/djwinter29-oss/suf2/releases).
Standalone builds target Linux x64, Windows x64 and macOS on Apple Silicon;
self-contained builds do not require the .NET SDK.

On Linux or macOS:

```sh
./suf2
./suf2 --cli --help
```

No arguments open the native package builder. Choose your image and keys,
build a signed package, review its details, then choose **Save as...**.
Invalid key files are rejected; after repairing a key at the same path,
choose **Recheck keys**. Saved files are never overwritten.

On Windows PowerShell, use `.\suf2.exe` for the desktop app and
`.\suf2.exe --cli --help | Out-Host` for CLI help. The pipeline waits for the
Windows GUI executable to finish.

See the [CLI user guide](https://github.com/djwinter29-oss/suf2/blob/main/host/command-line-guide.md)
for commands, conversion rules and local test-key generation.

## Documentation and support

- [SUF2 specification](https://github.com/djwinter29-oss/suf2/blob/main/docs/spec/suf2-specification.md)
- [Implementation status and assurance limits](https://github.com/djwinter29-oss/suf2/blob/main/docs/project/implementation-status.md)
- [Source code and project documentation](https://github.com/djwinter29-oss/suf2)
- [Report an issue](https://github.com/djwinter29-oss/suf2/issues)

## License

[BSD-3-Clause](https://github.com/djwinter29-oss/suf2/blob/main/LICENSE).


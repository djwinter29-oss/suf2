// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Reflection;
using System.Security.Cryptography;
using Suf2;

var version = typeof(Suf2Packer).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()
    ?.InformationalVersion.Split('+')[0];
if (args.Length != 1 || version != args[0])
    throw new InvalidOperationException($"Unexpected Core assembly version: {version}");

File.WriteAllBytes("firmware.bin", Enumerable.Range(0, 1025).Select(value => (byte)value).ToArray());
using (var key = ECDsa.Create(ECCurve.NamedCurves.nistP256))
    File.WriteAllText("signing-private.pem", key.ExportPkcs8PrivateKeyPem());

Suf2Package package;
using (var signingKey = Suf2KeyReader.LoadSigningKey("signing-private.pem"))
{
    var regions = FirmwareImageReader.Load("firmware.bin", baseAddress: 0x08000000);
    var metadata = new Suf2PackageMetadata(
        productName: "smoke-test",
        creator: "package-check",
        signingKeyId: 1,
        timestamp: 0,
        securityVersion: 0,
        familyId: 0x12345678);
    var options = new Suf2PackOptions(regions, metadata, signingKey);
    Suf2Packer.WriteExclusive("firmware.suf2", options);
    package = Suf2Packer.Build(options);

    var keyBytes = RandomNumberGenerator.GetBytes(32);
    using var masterKey = new Suf2MasterKey(keyBytes);
    CryptographicOperations.ZeroMemory(keyBytes);
    var encryptedOptions = new Suf2PackOptions(regions, metadata, signingKey)
    {
        Encryption = Suf2EncryptionMode.All,
        MasterKey = masterKey,
        MasterKeyId = 1
    };
    using var output = new MemoryStream();
    Suf2Packer.WriteTo(output, encryptedOptions);
    if (output.Length != package.Data.Length || !output.CanWrite)
        throw new InvalidOperationException("Encrypted stream output has an unexpected length or ownership.");
}

package.WriteExclusive("reviewed-firmware.suf2");
if (!File.ReadAllBytes("reviewed-firmware.suf2").AsSpan().SequenceEqual(package.Data.Span) ||
    package.Data.Length == 0 || package.Data.Length % 512 != 0 ||
    new FileInfo("firmware.suf2").Length != package.Data.Length)
    throw new InvalidOperationException("The installed package did not produce the expected complete output.");
try
{
    package.WriteExclusive("reviewed-firmware.suf2");
    throw new InvalidOperationException("The installed package overwrote an existing file.");
}
catch (IOException)
{
    if (!File.ReadAllBytes("reviewed-firmware.suf2").AsSpan().SequenceEqual(package.Data.Span))
        throw new InvalidOperationException("An existing package was modified.");
}
Console.WriteLine($"Installed Core {version}: signed file, encryption, key lifetime and exclusive save passed.");

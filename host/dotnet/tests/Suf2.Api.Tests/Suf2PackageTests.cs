// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Security.Cryptography;
using Xunit;

namespace Suf2.Api.Tests;

public sealed class Suf2PackageTests
{
    [Fact]
    public void Completed_package_saves_identical_encrypted_bytes_after_keys_are_disposed()
    {
        Suf2Package package;
        using (var key = ECDsa.Create(ECCurve.NamedCurves.nistP256))
        using (var master = new Suf2MasterKey(Enumerable.Range(1, 32).Select(value => (byte)value).ToArray()))
        {
            package = Suf2Packer.Build(new Suf2PackOptions(
                [new FirmwareRegion(0x1000, new byte[] { 1, 2, 3 })], "test", 1, 2, key)
            {
                Encryption = Suf2EncryptionMode.All,
                MasterKey = master,
                MasterKeyId = 7
            });
        }
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            var first = Path.Combine(directory.FullName, "first.suf2");
            var second = Path.Combine(directory.FullName, "second.suf2");
            package.WriteExclusive(first);
            Assert.Throws<IOException>(() => package.WriteExclusive(first));
            package.WriteExclusive(second);

            Assert.Equal(package.Data.ToArray(), File.ReadAllBytes(first));
            Assert.Equal(File.ReadAllBytes(first), File.ReadAllBytes(second));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }
}

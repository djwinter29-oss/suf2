// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Security.Cryptography;
using Suf2.Input.Regions;
using Suf2.Packaging;
using Xunit;

namespace Suf2.Core.Tests.Packaging;

public sealed class Suf2PackageWriterTests
{
    [Fact]
    public void Failed_completed_package_save_removes_its_partial_output()
    {
        var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        try
        {
            Assert.Throws<IOException>(() => Suf2PackageWriter.WriteExclusive(path, output =>
            {
                output.WriteByte(1);
                throw new IOException("Test write failure.");
            }));
            Assert.False(File.Exists(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static PackRequest Request(ECDsa key, Suf2EncryptionMode mode, uint? masterKeyId, byte[]? master,
        byte[]? image = null) => new(
        ImageRegionNormalizer.Normalize([new ImageSegment(0, image ?? [1])]),
        new Suf2PackageMetadata("", "", 0xffffffff, 0, 0, 0), key, mode, masterKeyId, master);

    [Fact]
    public void Writer_rejects_inconsistent_encryption_settings_before_creating_output()
    {
        var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key32 = new byte[32];
        key32[0] = 1;
        Assert.Throws<ArgumentException>(() => Suf2PackageWriter.WriteExclusive(
            path, Request(key, Suf2EncryptionMode.All, 1, null)));
        Assert.Throws<ArgumentException>(() => Suf2PackageWriter.WriteExclusive(
            path, Request(key, Suf2EncryptionMode.None, null, key32)));
        Assert.False(File.Exists(path));
    }

    [Fact]
    public void Encrypted_rebuilds_get_fresh_salts_and_do_not_overwrite_existing_packages()
    {
        var path = Path.GetTempFileName();
        File.Delete(path);
        try
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var master = Enumerable.Range(0, 32).Select(value => (byte)value).ToArray();
            var request = Request(key, Suf2EncryptionMode.All, 1, master, [1, 2, 3]);
            Suf2PackageWriter.WriteExclusive(path, request);
            var first = File.ReadAllBytes(path);
            Assert.Throws<IOException>(() => Suf2PackageWriter.WriteExclusive(path, request));
            Assert.Equal(first, File.ReadAllBytes(path));
            File.Delete(path);
            Suf2PackageWriter.WriteExclusive(path, request);
            var second = File.ReadAllBytes(path);
            Assert.False(first.AsSpan(44, 16).SequenceEqual(second.AsSpan(44, 16)));
        }
        finally
        {
            File.Delete(path);
        }
    }
}

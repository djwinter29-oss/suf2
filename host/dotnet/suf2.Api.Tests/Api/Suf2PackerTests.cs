// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Buffers.Binary;
using System.Security.Cryptography;
using Xunit;

namespace Suf2.Api.Tests.Api;

public sealed class Suf2PackerTests
{
    private const int BlockSize = 512;

    [Fact]
    public void WriteTo_does_not_take_stream_ownership()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var options = new Suf2PackOptions(
            [new FirmwareRegion(0x1000, new byte[] { 1, 2, 3 })], "test", 1, 2, key);
        using var output = new MemoryStream();

        Suf2Packer.WriteTo(output, options);

        Assert.True(output.CanWrite);
        var package = output.ToArray();
        Assert.NotEmpty(package);
        Assert.Equal(0, package.Length % BlockSize);
        Assert.Equal(0x32465553u, BinaryPrimitives.ReadUInt32LittleEndian(package));
    }

    [Fact]
    public void WriteExclusive_does_not_replace_an_existing_file()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var options = new Suf2PackOptions(
            [new FirmwareRegion(0x1000, new byte[] { 1, 2, 3 })], "test", 1, 2, key);
        var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        var existing = new byte[] { 7, 8, 9 };
        File.WriteAllBytes(path, existing);
        try
        {
            Assert.Throws<IOException>(() => Suf2Packer.WriteExclusive(path, options));
            Assert.Equal(existing, File.ReadAllBytes(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Pack_returns_a_block_sized_package()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var options = new Suf2PackOptions(
            [new FirmwareRegion(0x1000, new byte[] { 1, 2, 3 })], "test", 1, 2, key);

        var package = Suf2Packer.Pack(options);

        Assert.Equal(2 * BlockSize, package.Length);
        Assert.Equal(0x32465553u, BinaryPrimitives.ReadUInt32LittleEndian(package));
    }

    [Fact]
    public void WriteTo_rejects_encryption_without_key_material_before_writing()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var options = new Suf2PackOptions(
            [new FirmwareRegion(0x1000, new byte[] { 1, 2, 3 })], "test", 1, 2, key)
        {
            Encryption = Suf2EncryptionMode.Firmware
        };
        using var output = new MemoryStream();

        Assert.Throws<ArgumentException>(() => Suf2Packer.WriteTo(output, options));
        Assert.Empty(output.ToArray());
    }

    [Fact]
    public void WriteTo_applies_encryption_settings_to_manifest_and_image_blocks()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var keyBytes = new byte[32];
        keyBytes[0] = 1;
        using var masterKey = new Suf2MasterKey(keyBytes);
        var options = new Suf2PackOptions(
            [new FirmwareRegion(0x1000, new byte[] { 1, 2, 3 })], "test", 1, 2, key)
        {
            Encryption = Suf2EncryptionMode.All,
            MasterKey = masterKey,
            MasterKeyId = 7
        };
        using var output = new MemoryStream();

        Suf2Packer.WriteTo(output, options);

        var package = output.ToArray();
        Assert.Equal(11u, BinaryPrimitives.ReadUInt32LittleEndian(package.AsSpan(36, 4)));
        Assert.Equal(7u, BinaryPrimitives.ReadUInt32LittleEndian(package.AsSpan(40, 4)));
        var imageBlock = package.AsSpan(BlockSize);
        Assert.Equal(9u, BinaryPrimitives.ReadUInt32LittleEndian(imageBlock[36..40]));
        Assert.Equal(7u, BinaryPrimitives.ReadUInt32LittleEndian(imageBlock[40..44]));
    }

    [Fact]
    public void Pack_and_stream_api_write_identical_image_blocks()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var options = new Suf2PackOptions(
            [new FirmwareRegion(0x1000, new byte[600])], "test", 1, 2, key);
        using var output = new MemoryStream();

        Suf2Packer.WriteTo(output, options);
        var package = Suf2Packer.Pack(options);

        Assert.Equal(output.Length, package.Length);
        Assert.Equal(output.ToArray().AsSpan(BlockSize).ToArray(), package.AsSpan(BlockSize).ToArray());
    }
}

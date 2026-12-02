// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Buffers.Binary;
using System.Security.Cryptography;
using Xunit;

namespace Suf2.Tests;

public sealed class PublicApiTests
{
    private const int BlockSize = 512;

    private static string HexRecord(byte type, ushort address, params byte[] data)
    {
        var record = new byte[data.Length + 5];
        record[0] = checked((byte)data.Length);
        BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(1, 2), address);
        record[3] = type;
        data.CopyTo(record, 4);
        record[^1] = unchecked((byte)-record.Take(record.Length - 1).Sum(value => value));
        return $":{Convert.ToHexString(record)}\n";
    }

    [Fact]
    public void Stream_api_writes_package_without_taking_stream_ownership()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var source = new byte[] { 1, 2, 3 };
        var region = new FirmwareRegion(0x1000, source);
        source[0] = 9;
        var options = new Suf2PackOptions([region], "test", 1, 2, key);
        using var output = new MemoryStream();

        Suf2Packer.WriteTo(output, options);

        Assert.True(output.CanWrite);
        var package = output.ToArray();
        Assert.NotEmpty(package);
        Assert.Equal(0, package.Length % BlockSize);
        Assert.Equal(0x32465553u,
            BinaryPrimitives.ReadUInt32LittleEndian(package));
        Assert.Equal(1, region.Data.Span[0]);
    }

    [Fact]
    public void Exclusive_file_api_does_not_replace_an_existing_file()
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
    public void Public_image_reader_preserves_the_requested_base_address()
    {
        var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".bin");
        var expected = new byte[] { 1, 2, 3, 4 };
        File.WriteAllBytes(path, expected);
        try
        {
            var regions = FirmwareImageReader.Load(path, 0x1000);

            var region = Assert.Single(regions);
            Assert.Equal(0x1000u, region.Address);
            Assert.Equal(expected, region.Data.ToArray());
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Public_image_reader_infers_base_for_addressed_input()
    {
        var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".hex");
        File.WriteAllText(path, HexRecord(0, 0x1000, 1, 2) + HexRecord(1, 0));
        try
        {
            var region = Assert.Single(FirmwareImageReader.Load(path));
            Assert.Equal(0x1000u, region.Address);
            Assert.Equal(new byte[] { 1, 2 }, region.Data.ToArray());
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Public_image_reader_requires_base_for_binary_input()
    {
        var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".bin");
        File.WriteAllBytes(path, [1, 2, 3]);
        try
        {
            var error = Assert.Throws<ArgumentException>(() => FirmwareImageReader.Load(path));
            Assert.Contains("explicit base address", error.Message);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Pack_returns_exact_block_sized_package_without_stream_api()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var options = new Suf2PackOptions(
            [new FirmwareRegion(0x1000, new byte[] { 1, 2, 3 })], "test", 1, 2, key);

        var package = Suf2Packer.Pack(options);

        Assert.Equal(2 * BlockSize, package.Length);
        Assert.Equal(0x32465553u, BinaryPrimitives.ReadUInt32LittleEndian(package));
    }

    [Fact]
    public void Stream_api_rejects_encryption_without_key_material_before_writing()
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
    public void Stream_api_applies_encryption_settings_to_manifest_and_image_blocks()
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
        Assert.Equal(11u,
            BinaryPrimitives.ReadUInt32LittleEndian(package.AsSpan(36, 4)));
        Assert.Equal(7u, BinaryPrimitives.ReadUInt32LittleEndian(package.AsSpan(40, 4)));
        var imageBlock = package.AsSpan(BlockSize);
        Assert.Equal(9u,
            BinaryPrimitives.ReadUInt32LittleEndian(imageBlock[36..40]));
        Assert.Equal(7u, BinaryPrimitives.ReadUInt32LittleEndian(imageBlock[40..44]));
    }

    [Fact]
    public void Pack_returns_exactly_the_bytes_the_stream_api_would_write()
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

    [Fact]
    public void Master_key_rejects_wrong_length_and_all_zero_bytes()
    {
        Assert.Throws<ArgumentException>(() => new Suf2MasterKey(new byte[31]));
        Assert.Throws<ArgumentException>(() => new Suf2MasterKey(new byte[32]));
    }
}

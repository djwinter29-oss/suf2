// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Buffers.Binary;
using System.Security.Cryptography;
using Xunit;
using Xunit.Abstractions;

namespace Suf2.Api.Tests;

public sealed class Suf2PackerTests(ITestOutputHelper output)
{
    private const int BlockSize = 512;

    [Theory]
    [InlineData(nameof(Suf2Packer.Pack), false)]
    [InlineData(nameof(Suf2Packer.Pack), true)]
    [InlineData(nameof(Suf2Packer.Build), false)]
    [InlineData(nameof(Suf2Packer.Build), true)]
    [InlineData(nameof(Suf2Packer.WriteTo), false)]
    [InlineData(nameof(Suf2Packer.WriteTo), true)]
    [InlineData(nameof(Suf2Packer.WriteExclusive), false)]
    [InlineData(nameof(Suf2Packer.WriteExclusive), true)]
    public void Invalid_encryption_is_rejected_before_merging_images_or_allocating_output(string api, bool adjacent)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        const int half = 4 * 1024 * 1024;
        FirmwareRegion[] regions = adjacent
            ? [new FirmwareRegion(0, new byte[half]), new FirmwareRegion(half, new byte[half])]
            : [new FirmwareRegion(0, new byte[2 * half])];
        var options = new Suf2PackOptions(regions, "test", 1, 2, key)
        {
            Encryption = Suf2EncryptionMode.Firmware
        };
        var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        Action pack = api switch
        {
            nameof(Suf2Packer.Pack) => () => Suf2Packer.Pack(options),
            nameof(Suf2Packer.Build) => () => Suf2Packer.Build(options),
            nameof(Suf2Packer.WriteTo) => () => Suf2Packer.WriteTo(Stream.Null, options),
            nameof(Suf2Packer.WriteExclusive) => () => Suf2Packer.WriteExclusive(path, options),
            _ => throw new ArgumentException("Unsupported test API.", nameof(api))
        };
        try
        {
            Assert.Throws<ArgumentException>(pack);

            var before = GC.GetAllocatedBytesForCurrentThread();
            Assert.Throws<ArgumentException>(pack);
            var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            output.WriteLine($"{api}, adjacent={adjacent}: {allocated:N0} allocated bytes.");
            Assert.True(allocated < 64 * 1024, $"Rejected options allocated {allocated:N0} bytes.");
            Assert.False(File.Exists(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Theory]
    [InlineData("1.3.132.0.10")]
    [InlineData("1.3.132.0.34")]
    public void Non_P256_keys_are_rejected_by_all_output_APIs_before_writing(string oid)
    {
        using var key = new UnsupportedCurveKey(oid);
        var options = new Suf2PackOptions(
            [new FirmwareRegion(0x1000, new byte[] { 1, 2, 3 })], "test", 1, 2, key);
        using var output = new MemoryStream();
        var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        try
        {
            Assert.Throws<ArgumentException>(() => Suf2Packer.Pack(options));
            Assert.Throws<ArgumentException>(() => Suf2Packer.Build(options));
            Assert.Throws<ArgumentException>(() => Suf2Packer.WriteTo(output, options));
            Assert.Throws<ArgumentException>(() => Suf2Packer.WriteExclusive(path, options));
            Assert.Equal(0, output.Length);
            Assert.False(File.Exists(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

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

    [Theory]
    [InlineData(Suf2EncryptionMode.Firmware, false, 1U)]
    [InlineData(Suf2EncryptionMode.All, true, null)]
    [InlineData(Suf2EncryptionMode.All, true, 0U)]
    [InlineData(Suf2EncryptionMode.None, true, 1U)]
    [InlineData(Suf2EncryptionMode.None, false, 1U)]
    [InlineData((Suf2EncryptionMode)99, false, null)]
    public void All_output_APIs_reject_invalid_encryption_before_writing(
        Suf2EncryptionMode encryption, bool hasMasterKey, uint? masterKeyId)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var keyBytes = new byte[32];
        keyBytes[0] = 1;
        using var masterKey = new Suf2MasterKey(keyBytes);
        var options = new Suf2PackOptions(
            [new FirmwareRegion(0x1000, new byte[] { 1, 2, 3 })], "test", 1, 2, key)
        {
            Encryption = encryption,
            MasterKey = hasMasterKey ? masterKey : null,
            MasterKeyId = masterKeyId
        };
        using var output = new MemoryStream();
        output.WriteByte(0x5A);
        var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        try
        {
            Assert.Throws<ArgumentException>(() => Suf2Packer.Pack(options));
            Assert.Throws<ArgumentException>(() => Suf2Packer.Build(options));
            Assert.Throws<ArgumentException>(() => Suf2Packer.WriteTo(output, options));
            Assert.Throws<ArgumentException>(() => Suf2Packer.WriteExclusive(path, options));

            Assert.True(output.CanWrite);
            Assert.Equal(1, output.Position);
            Assert.Equal(new byte[] { 0x5A }, output.ToArray());
            Assert.False(File.Exists(path));
        }
        finally
        {
            File.Delete(path);
        }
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

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Metadata_options_preserve_signed_fields_and_honor_legacy_initializers(bool overrideMetadata)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var metadata = new Suf2PackageMetadata("product", "creator", 7, 42, 3, 0x1234);
        var options = overrideMetadata
            ? new Suf2PackOptions([new FirmwareRegion(0x1000, new byte[] { 1 })], metadata, key)
            {
                Creator = "override",
                Timestamp = 84,
                SecurityVersion = 6
            }
            : new Suf2PackOptions([new FirmwareRegion(0x1000, new byte[] { 1 })], metadata, key);

        var package = Suf2Packer.Pack(options);
        var manifest = package.AsSpan(76, 160);
        Assert.Equal("product", System.Text.Encoding.ASCII.GetString(manifest.Slice(4, 12)).TrimEnd('\0'));
        Assert.Equal(7U, BinaryPrimitives.ReadUInt32LittleEndian(manifest[16..]));
        Assert.Equal(overrideMetadata ? 84UL : 42UL, BinaryPrimitives.ReadUInt64LittleEndian(manifest[24..]));
        Assert.Equal(overrideMetadata ? "override" : "creator",
            System.Text.Encoding.ASCII.GetString(manifest.Slice(32, 16)).TrimEnd('\0'));
        Assert.Equal(overrideMetadata ? 6U : 3U, BinaryPrimitives.ReadUInt32LittleEndian(manifest[48..]));
        Assert.Equal(0x1234U, BinaryPrimitives.ReadUInt32LittleEndian(manifest[52..]));
    }

    [Fact]
    public void Metadata_options_revalidate_legacy_initializer_overrides_before_writing()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var metadata = new Suf2PackageMetadata("product", "creator", 7, 42, 3, 0x1234);
        var options = new Suf2PackOptions(
            [new FirmwareRegion(0x1000, new byte[] { 1 })], metadata, key)
        {
            Creator = new string('x', 16)
        };
        using var output = new MemoryStream();

        Assert.Throws<ArgumentException>(() => Suf2Packer.WriteTo(output, options));
        Assert.Equal(0, output.Length);
    }

    private sealed class UnsupportedCurveKey(string oid) : ECDsa
    {
        public override ECParameters ExportParameters(bool includePrivateParameters) =>
            new() { Curve = ECCurve.CreateFromOid(new Oid(oid)) };

        public override byte[] SignHash(byte[] hash) =>
            throw new InvalidOperationException("An unsupported key must be rejected before signing.");

        public override bool VerifyHash(byte[] hash, byte[] signature) =>
            throw new NotSupportedException();

        public override void ImportParameters(ECParameters parameters) =>
            throw new NotSupportedException();
    }
}

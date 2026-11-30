using System.Security.Cryptography;
using Suf2;
using Xunit;

namespace Suf2.Tests;

public sealed class PackingTests
{
    private static Options Parse(params string[] extra) => Options.Parse(
        ["pack", "--input", "image.bin", "--output", "image.suf2", "--key", "key.pem",
         "--product", "--PRODUCT", "--key-id", "4294967295", "--family", "0", "--base", "0", .. extra]);

    [Fact]
    public void Metadata_accepts_full_width_values_without_changing_names()
    {
        var options = Parse("--creator", "123456789012345", "--timestamp", "0xffffffffffffffff",
            "--security-version", "0xffffffff");
        Assert.Equal("--PRODUCT", options.Product);
        Assert.Equal(uint.MaxValue, options.KeyId);
        Assert.Equal(ulong.MaxValue, options.Timestamp);
        Assert.Equal(uint.MaxValue, options.SecurityVersion);
        Assert.Equal("123456789012345", options.Creator);
    }

    [Theory]
    [InlineData("--creator", "1234567890123456")]
    [InlineData("--creator", "line\nbreak")]
    [InlineData("--timestamp", "18446744073709551616")]
    [InlineData("--security-version", "-1")]
    [InlineData("--security-version", "4294967296")]
    [InlineData("--salt", "00000000000000000000000000000000")]
    [InlineData("--nonce", "000000000000000000000000")]
    [InlineData("--product-id", "00112233445566778899aabbccddeeff")]
    [InlineData("--encrypt", "unknown")]
    [InlineData("--encrypt", "all")]
    [InlineData("--master-key", "master.pem")]
    [InlineData("--end", "4096")]
    [InlineData("--fill", "255")]
    public void Invalid_or_incomplete_options_are_rejected(string name, string value)
    {
        Assert.Throws<ArgumentException>(() => Parse(name, value));
    }

    [Theory]
    [InlineData("--product", "1234567890123")]
    [InlineData("--product", "\u00e9")]
    [InlineData("--key-id", "0")]
    [InlineData("--key-id", "4294967296")]
    [InlineData("--family", "-1")]
    [InlineData("--family", "4294967296")]
    public void Required_fields_are_validated(string name, string value)
    {
        var args = new[] { "pack", "--input", "a", "--output", "b", "--key", "k",
            "--product", "", "--key-id", "1", "--family", "0", "--base", "0" };
        args[Array.IndexOf(args, name) + 1] = value;
        Assert.Throws<ArgumentException>(() => Options.Parse(args));
    }

    [Fact]
    public void Regions_merge_adjacent_bytes_without_allocating_or_filling_the_address_span()
    {
        var regions = ImageReader.Normalize(
            [new Segment(uint.MaxValue, [3]), new Segment(1, [2]), new Segment(0, [1])]);
        Assert.Equal(2, regions.Count);
        Assert.Equal(0UL, regions[0].Address);
        Assert.Equal(new byte[] { 1, 2 }, regions[0].Data);
        Assert.Equal((ulong)uint.MaxValue, regions[1].Address);
        Assert.Equal(new byte[] { 3 }, regions[1].Data);
        Assert.Throws<ArgumentException>(() => ImageReader.Normalize(
            [new Segment(0, [1, 2]), new Segment(1, [2])]));
        Assert.Throws<ArgumentException>(() => ImageReader.Normalize([new Segment(uint.MaxValue, [1, 2])]));
        Assert.Throws<ArgumentException>(() => ImageReader.Normalize(
            [new Segment(0, new byte[16 * 1024 * 1024 + 1])]));
    }

    [Fact]
    public void Master_bundles_enforce_canonical_encoding_flags_and_key_material()
    {
        var path = Path.GetTempFileName();
        try
        {
            var payload = new byte[41];
            "SUF2KMR1"u8.CopyTo(payload);
            payload[8] = 1;
            payload[9] = 42;
            void Save(string body) => File.WriteAllText(path,
                $"-----BEGIN SUF2 AES-256 MASTER KEY-----\n{body}\n-----END SUF2 AES-256 MASTER KEY-----\n");
            Save(Convert.ToBase64String(payload));
            Assert.Equal(payload[9..], MasterKeyReader.Read(path));
            Save(" " + Convert.ToBase64String(payload));
            Assert.Throws<ArgumentException>(() => MasterKeyReader.Read(path));
            foreach (var invalid in new[] { "legacy", "flags", "zero" })
            {
                var changed = payload.ToArray();
                if (invalid == "legacy")
                    "SUF2AES1"u8.CopyTo(changed);
                else if (invalid == "flags")
                    changed[8] = 2;
                else
                    changed[9] = 0;
                Save(Convert.ToBase64String(changed));
                Assert.Throws<ArgumentException>(() => MasterKeyReader.Read(path));
            }
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Encrypted_rebuilds_get_fresh_salts_and_do_not_overwrite_existing_packages()
    {
        var path = Path.GetTempFileName();
        File.Delete(path);
        try
        {
            var options = Parse("--encrypt", "all", "--master-key", "master.pem", "--master-key-id", "1")
                with { Output = path, Product = "", Creator = "" };
            var regions = ImageReader.Normalize([new Segment(0, [1, 2, 3])]);
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var manifest = PackageWriter.Manifest(regions, options, key);
            var master = Enumerable.Range(0, 32).Select(value => (byte)value).ToArray();
            PackageWriter.Write(options, regions, manifest, master);
            var first = File.ReadAllBytes(path);
            Assert.Throws<IOException>(() => PackageWriter.Write(options, regions, manifest, master));
            Assert.Equal(first, File.ReadAllBytes(path));
            File.Delete(path);
            PackageWriter.Write(options, regions, manifest, master);
            var second = File.ReadAllBytes(path);
            Assert.False(first.AsSpan(44, 16).SequenceEqual(second.AsSpan(44, 16)));
        }
        finally
        {
            File.Delete(path);
        }
    }
}

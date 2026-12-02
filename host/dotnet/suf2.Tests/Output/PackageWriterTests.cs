using System.Security.Cryptography;
using Suf2.Cli;
using Suf2.Input;
using Suf2.Output;
using Xunit;

namespace Suf2.Tests.Output;

public sealed class PackageWriterTests
{
    private static Options Parse(params string[] extra) => Options.Parse(
        ["pack", "--input", "image.bin", "--output", "image.suf2", "--key", "key.pem",
         "--product", "", "--key-id", "4294967295", "--family", "0", "--base", "0", .. extra]);

    [Fact]
    public void Manifest_is_signed_with_a_low_s_signature_and_rejects_bad_metadata()
    {
        var regions = ImageReader.Normalize([new Segment(0, [1, 2, 3])]);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var metadata = Parse().ToMetadata();
        var manifest = ManifestBuilder.Build(regions, metadata, key);
        Assert.Equal(120 + 40, manifest.Length);
        var signature = manifest.AsSpan(manifest.Length - 64);
        Assert.True(key.VerifyData(
            [.. "SUF2-REGION-MANIFEST\0"u8.ToArray(), .. manifest[..^64]], signature,
            HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        Assert.Throws<ArgumentException>(() => ManifestBuilder.Build(regions, metadata with { KeyId = 0 }, key));
        Assert.Throws<ArgumentException>(() => ManifestBuilder.Build(regions, metadata with { Product = new string('a', 13) }, key));
    }

    [Fact]
    public void Writer_rejects_inconsistent_encryption_settings_before_creating_output()
    {
        var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        var regions = ImageReader.Normalize([new Segment(0, [1])]);
        var key32 = new byte[32];
        key32[0] = 1;
        Assert.Throws<ArgumentException>(() => Suf2PackageWriter.Write(
            new PackageSettings(path, 0, EncryptionMode.All, 1), regions, [0], null));
        Assert.Throws<ArgumentException>(() => Suf2PackageWriter.Write(
            new PackageSettings(path, 0, EncryptionMode.None, null), regions, [0], key32));
        Assert.False(File.Exists(path));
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
            var settings = options.ToPackageSettings();
            var regions = ImageReader.Normalize([new Segment(0, [1, 2, 3])]);
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var manifest = ManifestBuilder.Build(regions, options.ToMetadata(), key);
            var master = Enumerable.Range(0, 32).Select(value => (byte)value).ToArray();
            Suf2PackageWriter.Write(settings, regions, manifest, master);
            var first = File.ReadAllBytes(path);
            Assert.Throws<IOException>(() => Suf2PackageWriter.Write(settings, regions, manifest, master));
            Assert.Equal(first, File.ReadAllBytes(path));
            File.Delete(path);
            Suf2PackageWriter.Write(settings, regions, manifest, master);
            var second = File.ReadAllBytes(path);
            Assert.False(first.AsSpan(44, 16).SequenceEqual(second.AsSpan(44, 16)));
        }
        finally
        {
            File.Delete(path);
        }
    }
}

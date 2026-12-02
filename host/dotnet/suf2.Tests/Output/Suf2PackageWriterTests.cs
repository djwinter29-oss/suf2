using System.Security.Cryptography;
using Suf2.Input;
using Suf2.Output;
using Xunit;

namespace Suf2.Tests.Output;

public sealed class Suf2PackageWriterTests
{
    [Fact]
    public void Writer_rejects_inconsistent_encryption_settings_before_creating_output()
    {
        var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        var regions = ImageReader.Normalize([new Segment(0, [1])]);
        var key32 = new byte[32];
        key32[0] = 1;
        Assert.Throws<ArgumentException>(() => Suf2PackageWriter.Write(
            path, new PackageSettings(0, Suf2EncryptionMode.All, 1), regions, [0], null));
        Assert.Throws<ArgumentException>(() => Suf2PackageWriter.Write(
            path, new PackageSettings(0, Suf2EncryptionMode.None, null), regions, [0], key32));
        Assert.False(File.Exists(path));
    }

    [Fact]
    public void Encrypted_rebuilds_get_fresh_salts_and_do_not_overwrite_existing_packages()
    {
        var path = Path.GetTempFileName();
        File.Delete(path);
        try
        {
            var options = PackageTestOptions.Parse("--encrypt", "all", "--master-key", "master.pem", "--master-key-id", "1")
                with { Output = path, Product = "", Creator = "" };
            var settings = new PackageSettings(options.Family, options.Encrypt, options.MasterKeyId);
            var regions = ImageReader.Normalize([new Segment(0, [1, 2, 3])]);
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var metadata = new ManifestMetadata(options.Product, options.Creator, options.KeyId,
                options.Timestamp, options.SecurityVersion, options.Family);
            var manifest = ManifestBuilder.Build(regions, metadata, key);
            var master = Enumerable.Range(0, 32).Select(value => (byte)value).ToArray();
            Suf2PackageWriter.Write(path, settings, regions, manifest, master);
            var first = File.ReadAllBytes(path);
            Assert.Throws<IOException>(() => Suf2PackageWriter.Write(path, settings, regions, manifest, master));
            Assert.Equal(first, File.ReadAllBytes(path));
            File.Delete(path);
            Suf2PackageWriter.Write(path, settings, regions, manifest, master);
            var second = File.ReadAllBytes(path);
            Assert.False(first.AsSpan(44, 16).SequenceEqual(second.AsSpan(44, 16)));
        }
        finally
        {
            File.Delete(path);
        }
    }
}

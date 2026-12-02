using System.Security.Cryptography;
using Suf2.Keys;
using Xunit;

namespace Suf2.Tests.Keys;

public sealed class KeyFileTests
{
    [Fact]
    public void Generated_keys_round_trip_and_are_never_overwritten()
    {
        var directory = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        try
        {
            KeyGenerator.Run(directory, false, false);
            using var signing = SigningKeyReader.Read(Path.Combine(directory, "signing-private.pem"));
            var master = MasterKeyReader.Read(Path.Combine(directory, "master-key.pem"));
            Assert.Equal(32, master.Length);
            if (!OperatingSystem.IsWindows())
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite,
                    File.GetUnixFileMode(Path.Combine(directory, "master-key.pem")));
            Assert.Throws<ArgumentException>(() => KeyGenerator.Run(directory, false, false));
        }
        finally
        {
            if (Directory.Exists(directory))
                Directory.Delete(directory, true);
        }
    }

    [Fact]
    public void Signing_key_reader_rejects_non_p256_and_malformed_pem()
    {
        var path = Path.GetTempFileName();
        try
        {
            using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
            File.WriteAllText(path, p384.ExportPkcs8PrivateKeyPem());
            Assert.Throws<ArgumentException>(() => SigningKeyReader.Read(path));
            File.WriteAllText(path, "not a pem");
            Assert.Throws<ArgumentException>(() => SigningKeyReader.Read(path));
        }
        finally
        {
            File.Delete(path);
        }
    }
}

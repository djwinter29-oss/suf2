// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Suf2.Cli.Keygen;
using Suf2.Keys;
using Xunit;

namespace Suf2.Tests.Cli.Keygen;

public sealed class KeyGeneratorTests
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
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Security.Cryptography;
using Suf2.Keys;
using Xunit;

namespace Suf2.Core.Tests.Keys;

public sealed class SigningKeyReaderTests
{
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

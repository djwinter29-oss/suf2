// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Security.Cryptography;
using System.Text;

namespace Suf2.Keys;

internal static class SigningKeyReader
{
    internal static ECDsa Read(string path)
    {
        using var file = File.OpenRead(path);
        if (file.Length > 16 * 1024)
            throw new ArgumentException("Signing key PEM is too large.");
        using var reader = new StreamReader(file, Encoding.ASCII, false);
        var pem = reader.ReadToEnd().Trim();
        const string begin = "-----BEGIN PRIVATE KEY-----";
        const string end = "-----END PRIVATE KEY-----";
        if (!pem.StartsWith(begin, StringComparison.Ordinal) ||
            !pem.EndsWith(end, StringComparison.Ordinal))
            throw new ArgumentException("Key must be one unencrypted PKCS#8 PRIVATE KEY PEM.");
        byte[] der;
        try
        {
            der = Convert.FromBase64String(pem[begin.Length..^end.Length]);
        }
        catch (FormatException)
        {
            throw new ArgumentException("Invalid PKCS#8 private PEM.");
        }
        var key = ECDsa.Create();
        try
        {
            key.ImportPkcs8PrivateKey(der, out var bytesRead);
            if (bytesRead != der.Length ||
                key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7")
                throw new ArgumentException("Key must use the named P-256 curve.");
            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(der);
        }
    }
}

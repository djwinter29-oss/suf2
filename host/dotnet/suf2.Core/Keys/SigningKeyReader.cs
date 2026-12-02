// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Security.Cryptography;

namespace Suf2.Keys;

internal static class SigningKeyReader
{
    internal static ECDsa Read(string path)
    {
        using var file = File.OpenRead(path);
        if (file.Length > 16 * 1024)
            throw new ArgumentException("Signing key PEM is too large.");
        var data = new byte[(int)file.Length];
        char[]? chars = null;
        byte[]? der = null;
        try
        {
            file.ReadExactly(data);
            if (file.ReadByte() != -1 || data.Any(b => b > 0x7f))
                throw new ArgumentException("Signing key PEM must be bounded ASCII text.");
            chars = new char[data.Length];
            for (var index = 0; index < data.Length; index++)
                chars[index] = (char)data[index];
            var start = 0;
            var contentEnd = chars.Length;
            while (start < contentEnd && char.IsWhiteSpace(chars[start]))
                start++;
            while (contentEnd > start && char.IsWhiteSpace(chars[contentEnd - 1]))
                contentEnd--;
            var pem = chars.AsSpan(start, contentEnd - start);
            const string begin = "-----BEGIN PRIVATE KEY-----";
            const string endMarker = "-----END PRIVATE KEY-----";
            if (!pem.StartsWith(begin, StringComparison.Ordinal) ||
                !pem.EndsWith(endMarker, StringComparison.Ordinal))
                throw new ArgumentException("Key must be one unencrypted PKCS#8 PRIVATE KEY PEM.");
            var base64 = pem[begin.Length..^endMarker.Length];
            der = new byte[base64.Length];
            if (!Convert.TryFromBase64Chars(base64, der, out var derLength))
                throw new ArgumentException("Invalid PKCS#8 private PEM.");
            var key = ECDsa.Create();
            try
            {
                key.ImportPkcs8PrivateKey(der.AsSpan(0, derLength), out var bytesRead);
                if (bytesRead != derLength ||
                    key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7")
                    throw new ArgumentException("Key must use the named P-256 curve.");
                return key;
            }
            catch
            {
                key.Dispose();
                throw;
            }
        }
        finally
        {
            if (der is not null)
                CryptographicOperations.ZeroMemory(der);
            if (chars is not null)
                Array.Clear(chars);
            CryptographicOperations.ZeroMemory(data);
        }
    }
}

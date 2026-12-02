// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Security.Cryptography;

namespace Suf2.Keys;

internal static class MasterKeyReader
{
    internal static byte[] Read(string path)
    {
        using var file = File.OpenRead(path);
        if (file.Length > 16 * 1024)
            throw new ArgumentException("Master-key PEM is too large.");
        var data = new byte[(int)file.Length];
        char[]? chars = null;
        try
        {
            file.ReadExactly(data);
            if (file.ReadByte() != -1 || data.Any(b => b > 0x7f))
                throw new ArgumentException("Master-key PEM must be bounded ASCII text.");
            chars = new char[data.Length];
            for (var index = 0; index < data.Length; index++)
                chars[index] = (char)data[index];
            var content = chars.AsSpan();
            var offset = 0;
            if (!TryReadLine(content, ref offset, out var beginStart, out var beginLength) ||
                !TryReadLine(content, ref offset, out var keyStart, out var keyLength) ||
                !TryReadLine(content, ref offset, out var endStart, out var endLength) ||
                TryReadLine(content, ref offset, out _, out _))
                throw new ArgumentException("Master-key PEM must use canonical base64 lines.");
            if (!content.Slice(beginStart, beginLength).SequenceEqual("-----BEGIN SUF2 AES-256 MASTER KEY-----") ||
                !content.Slice(endStart, endLength).SequenceEqual("-----END SUF2 AES-256 MASTER KEY-----"))
                throw new ArgumentException("Expected a SUF2 AES-256 MASTER KEY PEM bundle.");
            var keyText = content.Slice(keyStart, keyLength);
            if (keyText.Length != 56)
                throw new ArgumentException("Invalid canonical SUF2 master-key bundle.");
            Span<byte> payload = stackalloc byte[41];
            try
            {
                if (!Convert.TryFromBase64Chars(keyText, payload, out var payloadLength) ||
                    payloadLength != payload.Length)
                    throw new FormatException("Invalid SUF2 master-key base64.");
                Span<char> canonical = stackalloc char[56];
                try
                {
                    if (!Convert.TryToBase64Chars(payload, canonical, out var canonicalLength) ||
                        !keyText.SequenceEqual(canonical[..canonicalLength]) ||
                        !payload[..8].SequenceEqual("SUF2KMR1"u8))
                        throw new ArgumentException("Invalid canonical SUF2 master-key bundle.");
                }
                finally
                {
                    canonical.Clear();
                }
                if ((payload[8] & ~1) != 0 || !payload[9..].ContainsAnyExcept((byte)0))
                    throw new ArgumentException("Master-key flags are unsupported or the key is all zero.");
                return payload[9..].ToArray();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payload);
            }
        }
        finally
        {
            if (chars is not null)
                Array.Clear(chars);
            CryptographicOperations.ZeroMemory(data);
        }
    }

    private static bool TryReadLine(ReadOnlySpan<char> content, ref int offset,
        out int lineStart, out int lineLength)
    {
        if (offset >= content.Length)
        {
            lineStart = 0;
            lineLength = 0;
            return false;
        }

        lineStart = offset;
        while (offset < content.Length && content[offset] is not ('\r' or '\n'))
            offset++;
        lineLength = offset - lineStart;
        if (offset < content.Length && content[offset++] == '\r' &&
            offset < content.Length && content[offset] == '\n')
            offset++;
        return true;
    }
}

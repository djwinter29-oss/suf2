// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Security.Cryptography;
using System.Text;

namespace Suf2.Keys;

internal static class MasterKeyReader
{
    internal static byte[] Read(string path)
    {
        using var file = File.OpenRead(path);
        if (file.Length > 16 * 1024)
            throw new ArgumentException("Master-key PEM is too large.");
        var data = new byte[(int)file.Length];
        try
        {
            file.ReadExactly(data);
            if (file.ReadByte() != -1 || data.Any(b => b > 0x7f))
                throw new ArgumentException("Master-key PEM must be bounded ASCII text.");
            using var reader = new StringReader(Encoding.ASCII.GetString(data));
            var lines = new List<string>();
            while (reader.ReadLine() is { } line)
            {
                lines.Add(line);
                if (lines.Count > 3)
                    throw new ArgumentException("Master-key PEM must use canonical base64 lines.");
            }
            if (lines.Count != 3 || lines[0] != "-----BEGIN SUF2 AES-256 MASTER KEY-----" ||
                lines[2] != "-----END SUF2 AES-256 MASTER KEY-----")
                throw new ArgumentException("Expected a SUF2 AES-256 MASTER KEY PEM bundle.");
            var payload = Convert.FromBase64String(lines[1]);
            try
            {
                if (lines[1].Length > 64 || Convert.ToBase64String(payload) != lines[1] ||
                    payload.Length != 41 || !payload.AsSpan(0, 8).SequenceEqual("SUF2KMR1"u8))
                    throw new ArgumentException("Invalid canonical SUF2 master-key bundle.");
                if ((payload[8] & ~1) != 0 || !payload.AsSpan(9).ContainsAnyExcept((byte)0))
                    throw new ArgumentException("Master-key flags are unsupported or the key is all zero.");
                return payload.AsSpan(9).ToArray();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payload);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(data);
        }
    }
}

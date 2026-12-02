// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Security.Cryptography;

namespace Suf2.Keys;

internal static class PemFile
{
    private const int MaxBytes = 16 * 1024;

    // The caller must clear the returned characters after parsing.
    internal static char[] ReadChars(string path, string name)
    {
        using var file = File.OpenRead(path);
        if (file.Length > MaxBytes)
            throw new ArgumentException($"{name} PEM is too large.");
        var data = new byte[(int)file.Length];
        try
        {
            file.ReadExactly(data);
            if (file.ReadByte() != -1 || data.AsSpan().ContainsAnyExceptInRange((byte)0, (byte)0x7f))
                throw new ArgumentException($"{name} PEM must be bounded ASCII text.");
            var chars = new char[data.Length];
            for (var index = 0; index < data.Length; index++)
                chars[index] = (char)data[index];
            return chars;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(data);
        }
    }
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Security.Cryptography;

namespace Suf2;

/// <summary>Holds a 32-byte SUF2 master key and zeroes it when disposed.</summary>
public sealed class Suf2MasterKey : IDisposable
{
    private byte[]? _key;

    /// <summary>Creates a master key by copying the supplied bytes.</summary>
    /// <param name="key">Exactly 32 bytes that are not all zero.</param>
    /// <exception cref="ArgumentException">The key length is wrong or the key is all zero.</exception>
    public Suf2MasterKey(ReadOnlySpan<byte> key)
    {
        if (key.Length != 32 || !key.ContainsAnyExcept((byte)0))
            throw new ArgumentException("A master key must be 32 bytes and not all zero.", nameof(key));
        _key = key.ToArray();
    }

    internal byte[] Buffer => _key ?? throw new ObjectDisposedException(nameof(Suf2MasterKey));

    /// <summary>Zeroes the key bytes. Later use of the key throws <see cref="ObjectDisposedException"/>.</summary>
    public void Dispose()
    {
        if (_key is null)
            return;
        CryptographicOperations.ZeroMemory(_key);
        _key = null;
    }
}

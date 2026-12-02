// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Security.Cryptography;
using Suf2.Keys;

namespace Suf2;

/// <summary>Loads SUF2 signing and encryption key files from local storage.</summary>
public static class Suf2KeyReader
{
    /// <summary>Loads an unencrypted PKCS#8 P-256 private key.</summary>
    /// <param name="path">Path to the private-key PEM file.</param>
    /// <returns>A signing key owned by the caller.</returns>
    /// <exception cref="ArgumentException">The PEM or key curve is unsupported.</exception>
    /// <exception cref="CryptographicException">The PEM contains invalid key material.</exception>
    /// <exception cref="IOException">The file cannot be read.</exception>
    public static ECDsa LoadSigningKey(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        return SigningKeyReader.Read(path);
    }

    /// <summary>Loads the raw key bytes from a SUF2 AES-256 master-key PEM bundle.</summary>
    /// <param name="path">Path to the master-key PEM file.</param>
    /// <returns>A master key that the caller must dispose when finished.</returns>
    /// <exception cref="ArgumentException">The bundle is malformed or its key is invalid.</exception>
    /// <exception cref="FormatException">The bundle contains invalid base64.</exception>
    /// <exception cref="IOException">The file cannot be read.</exception>
    public static Suf2MasterKey LoadMasterKey(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var bytes = MasterKeyReader.Read(path);
        try
        {
            return new Suf2MasterKey(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }
}

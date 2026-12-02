// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Security.Cryptography;
using Suf2.Packaging;

namespace Suf2;

/// <summary>Creates authenticated SUF2 packages from address-preserving firmware regions.</summary>
public static class Suf2Packer
{
    /// <summary>Builds a complete signed package in memory for inspection and later saving.</summary>
    /// <param name="options">Metadata, image, signing key, and optional encryption settings.</param>
    /// <returns>A completed package independent of the supplied keys' lifetimes.</returns>
    /// <exception cref="ArgumentException">Package options are invalid.</exception>
    /// <exception cref="CryptographicException">Signing or encryption fails.</exception>
    public static Suf2Package Build(Suf2PackOptions options) => new(Pack(options));

    /// <summary>Builds a complete package in memory.</summary>
    /// <param name="options">Package metadata, image, signing key, and optional encryption settings.</param>
    /// <returns>The complete package bytes.</returns>
    /// <remarks>
    /// Invalid options are rejected before allocating the output buffer.
    /// Use <see cref="WriteTo"/> for larger packages to avoid buffering the complete output.
    /// </remarks>
    /// <exception cref="ArgumentException">The options, regions, or encryption settings are invalid.</exception>
    /// <exception cref="CryptographicException">Signing or encryption fails.</exception>
    public static byte[] Pack(Suf2PackOptions options)
    {
        var request = Prepare(options);
        var result = new byte[Suf2PackageWriter.GetPackageLength(request.Image)];
        using var output = new MemoryStream(result);
        Suf2PackageWriter.WriteTo(output, request);
        if (output.Position != result.Length)
            throw new InvalidOperationException("Package writer produced an unexpected output length.");
        return result;
    }

    /// <summary>Writes a package at the stream's current position without taking ownership of the stream.</summary>
    /// <param name="output">Writable destination stream.</param>
    /// <param name="options">Package metadata, image, signing key, and optional encryption settings.</param>
    /// <remarks>The stream is not closed or flushed. A failure may leave partial package bytes in it.</remarks>
    /// <exception cref="ArgumentException">The stream is not writable or package options are invalid.</exception>
    /// <exception cref="IOException">The destination stream cannot accept the package bytes.</exception>
    /// <exception cref="CryptographicException">Signing or encryption fails.</exception>
    public static void WriteTo(Stream output, Suf2PackOptions options)
    {
        ArgumentNullException.ThrowIfNull(output);
        if (!output.CanWrite)
            throw new ArgumentException("Output stream must be writable.", nameof(output));
        Suf2PackageWriter.WriteTo(output, Prepare(options));
    }

    /// <summary>Writes a complete package to a new file without replacing an existing file.</summary>
    /// <param name="path">Destination path. Existing files are never overwritten.</param>
    /// <param name="options">Package metadata, image, signing key, and optional encryption settings.</param>
    /// <exception cref="ArgumentException">The path or package options are invalid.</exception>
    /// <exception cref="IOException">
    /// The output cannot be created or written. If cleanup also fails, the inner aggregate
    /// exception preserves both failures.
    /// </exception>
    /// <exception cref="CryptographicException">Signing or encryption fails.</exception>
    public static void WriteExclusive(string path, Suf2PackOptions options)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        Suf2PackageWriter.WriteExclusive(path, Prepare(options));
    }

    private static PackRequest Prepare(Suf2PackOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return options.CreateRequest();
    }
}

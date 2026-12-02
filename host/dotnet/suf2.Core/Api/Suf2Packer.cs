using System.Security.Cryptography;
using Suf2.Input;
using Suf2.Output;

namespace Suf2;

/// <summary>Creates authenticated SUF2 packages from address-preserving firmware regions.</summary>
public static class Suf2Packer
{
    private sealed record PackRequest(
        List<Segment> Image, ManifestMetadata Metadata, PackageSettings Settings, byte[]? MasterKey);

    /// <summary>Builds a complete package in memory.</summary>
    /// <param name="options">Package metadata, image, signing key, and optional encryption settings.</param>
    /// <returns>The complete package bytes.</returns>
    /// <remarks>Use <see cref="WriteTo"/> for larger packages to avoid buffering the complete output.</remarks>
    /// <exception cref="ArgumentException">The options, regions, or encryption settings are invalid.</exception>
    /// <exception cref="CryptographicException">Signing or encryption fails.</exception>
    public static byte[] Pack(Suf2PackOptions options)
    {
        using var output = new MemoryStream();
        WriteTo(output, options);
        return output.ToArray();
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
        var request = Prepare(options);
        try
        {
            PackageBuilder.WriteTo(output, request.Image, request.Metadata, request.Settings,
                options.SigningKey, request.MasterKey);
        }
        finally
        {
            ClearMasterKey(request.MasterKey);
        }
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
        var request = Prepare(options);
        try
        {
            PackageBuilder.WriteExclusive(path, request.Image, request.Metadata, request.Settings,
                options.SigningKey, request.MasterKey);
        }
        finally
        {
            ClearMasterKey(request.MasterKey);
        }
    }

    private static PackRequest Prepare(Suf2PackOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var segments = new List<Segment>(options.Regions.Count);
        foreach (var region in options.Regions)
        {
            ArgumentNullException.ThrowIfNull(region);
            segments.Add(new Segment(region.Address, region.Buffer));
        }
        var image = ImageReader.Normalize(segments);
        var masterKey = options.MasterKey?.ToArray();
        var settings = new PackageSettings(options.FamilyId, options.Encryption, options.MasterKeyId);
        var metadata = new ManifestMetadata(options.ProductName, options.Creator,
            options.SigningKeyId, options.Timestamp, options.SecurityVersion, options.FamilyId);
        return new PackRequest(image, metadata, settings, masterKey);
    }

    private static void ClearMasterKey(byte[]? key)
    {
        if (key is not null)
            CryptographicOperations.ZeroMemory(key);
    }
}

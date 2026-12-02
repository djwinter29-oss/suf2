using System.Security.Cryptography;
using Suf2.Input;

namespace Suf2.Output;

internal static class PackageBuilder
{
    internal static void WriteExclusive(string path, IReadOnlyList<Segment> normalizedImage,
        ManifestMetadata metadata, PackageSettings settings, ECDsa signingKey, byte[]? masterKey)
    {
        var manifest = BuildManifest(normalizedImage, metadata, settings, signingKey, masterKey);
        Suf2PackageWriter.Write(path, settings, normalizedImage, manifest, masterKey);
    }

    internal static void WriteTo(Stream output, IReadOnlyList<Segment> normalizedImage,
        ManifestMetadata metadata, PackageSettings settings, ECDsa signingKey, byte[]? masterKey)
    {
        var manifest = BuildManifest(normalizedImage, metadata, settings, signingKey, masterKey);
        Suf2PackageWriter.WriteTo(output, settings, normalizedImage, manifest, masterKey);
    }

    private static byte[] BuildManifest(IReadOnlyList<Segment> normalizedImage,
        ManifestMetadata metadata, PackageSettings settings, ECDsa signingKey, byte[]? masterKey)
    {
        Suf2PackageWriter.Validate(settings, masterKey);
        return ManifestBuilder.Build(normalizedImage, metadata, signingKey);
    }
}

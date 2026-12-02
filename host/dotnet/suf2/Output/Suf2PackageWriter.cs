using Suf2.Input;

namespace Suf2.Output;

internal static class Suf2PackageWriter
{
    private const int ManifestChunk = 432;
    private const int ImageChunk = 256;

    internal static void Write(PackageSettings settings, IReadOnlyList<Segment> image, byte[] manifest,
        byte[]? masterKey = null)
    {
        Validate(settings, masterKey);
        var count = checked((uint)(ChunkCount(manifest.Length, ManifestChunk) +
            image.Sum(region => ChunkCount(region.Data.Length, ImageChunk))));
        using var encoder = new PackageBlockEncoder(settings, count, masterKey);
        using var output = new FileStream(settings.Output, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        try
        {
            uint number = 0;
            for (var offset = 0; offset < manifest.Length; offset += ManifestChunk)
                output.Write(encoder.Encode(number++, PackageBlockEncoder.ManifestFlags, (uint)offset,
                    manifest.AsSpan(offset, Math.Min(ManifestChunk, manifest.Length - offset))));
            foreach (var region in image)
                for (var offset = 0; offset < region.Data.Length; offset += ImageChunk)
                    output.Write(encoder.Encode(number++, PackageBlockEncoder.ImageFlags,
                        checked((uint)(region.Address + (ulong)offset)),
                        region.Data.AsSpan(offset, Math.Min(ImageChunk, region.Data.Length - offset))));
            output.Flush(flushToDisk: true);
        }
        catch
        {
            output.Dispose();
            try { File.Delete(settings.Output); }
            catch (Exception cleanup) when (cleanup is IOException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine("Error: Cannot remove partial output; delete it before retrying.");
            }
            throw;
        }
    }

    private static int ChunkCount(int length, int chunk) => (length + chunk - 1) / chunk;

    private static void Validate(PackageSettings settings, byte[]? masterKey)
    {
        if (!Enum.IsDefined(settings.Encrypt))
            throw new ArgumentException("Unsupported encryption mode.");
        if (settings.Encrypt == EncryptionMode.None && (masterKey is not null || settings.MasterKeyId.HasValue))
            throw new ArgumentException("Master-key options require encryption.");
        if (settings.Encrypt != EncryptionMode.None &&
            (masterKey is not { Length: 32 } || !masterKey.Any(b => b != 0) ||
             settings.MasterKeyId is null or 0))
            throw new ArgumentException("Encryption needs a nonzero master key and master-key ID.");
    }
}

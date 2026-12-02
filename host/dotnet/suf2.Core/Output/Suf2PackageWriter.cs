using Suf2.Input;

namespace Suf2.Output;

internal static class Suf2PackageWriter
{
    private const int ManifestChunk = 432;
    private const int ImageChunk = 256;

    internal static void Write(string path, PackageSettings settings, IReadOnlyList<Segment> image,
        byte[] manifest, byte[]? masterKey = null)
    {
        Validate(settings, masterKey);
        using var encoder = CreateEncoder(settings, image, manifest, masterKey);
        var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        try
        {
            WriteBlocks(output, encoder, image, manifest);
            output.Flush(flushToDisk: true);
            output.Dispose();
        }
        catch (Exception writeError)
        {
            var cleanupErrors = new List<Exception>();
            try { output.Dispose(); }
            catch (Exception cleanup) { cleanupErrors.Add(cleanup); }
            try { File.Delete(path); }
            catch (Exception cleanup) { cleanupErrors.Add(cleanup); }
            if (cleanupErrors.Count != 0)
            {
                cleanupErrors.Insert(0, writeError);
                throw new IOException(
                    $"Package write failed and cleanup of output '{path}' also failed.",
                    new AggregateException(cleanupErrors));
            }
            throw;
        }
    }

    internal static void WriteTo(Stream output, PackageSettings settings, IReadOnlyList<Segment> image,
        byte[] manifest, byte[]? masterKey = null)
    {
        if (!output.CanWrite)
            throw new ArgumentException("Output stream must be writable.", nameof(output));
        Validate(settings, masterKey);
        using var encoder = CreateEncoder(settings, image, manifest, masterKey);
        WriteBlocks(output, encoder, image, manifest);
    }

    private static PackageBlockEncoder CreateEncoder(PackageSettings settings,
        IReadOnlyList<Segment> image, byte[] manifest, byte[]? masterKey)
    {
        var count = checked((uint)(ChunkCount(manifest.Length, ManifestChunk) +
            image.Sum(region => ChunkCount(region.Data.Length, ImageChunk))));
        return new PackageBlockEncoder(settings, count, masterKey);
    }

    private static void WriteBlocks(Stream output, PackageBlockEncoder encoder,
        IReadOnlyList<Segment> image, byte[] manifest)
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
    }

    private static int ChunkCount(int length, int chunk) => (length + chunk - 1) / chunk;

    internal static void Validate(PackageSettings settings, byte[]? masterKey)
    {
        if (!Enum.IsDefined(settings.Encrypt))
            throw new ArgumentException("Unsupported encryption mode.");
        if (settings.Encrypt == Suf2EncryptionMode.None &&
            (masterKey is not null || settings.MasterKeyId.HasValue))
            throw new ArgumentException("Master-key options require encryption.");
        if (settings.Encrypt != Suf2EncryptionMode.None &&
            (masterKey is not { Length: 32 } || !masterKey.Any(b => b != 0) ||
             settings.MasterKeyId is null or 0))
            throw new ArgumentException("Encryption needs a nonzero master key and master-key ID.");
    }
}

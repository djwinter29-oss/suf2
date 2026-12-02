// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Suf2.Input.Regions;
using Suf2.WireFormat;

namespace Suf2.Packaging;

internal static class Suf2PackageWriter
{
    private const int ManifestChunk = 432;
    private const int ImageChunk = 256;

    internal static void WriteExclusive(string path, PackRequest request)
    {
        var manifest = BuildManifest(request);
        using var encoder = new PackageBlockEncoder(request, BlockCount(request.Image, manifest.Length));
        WriteExclusive(path, output => WriteBlocks(output, encoder, request.Image, manifest));
    }

    internal static void WriteExclusive(string path, Action<FileStream> write)
    {
        var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        try
        {
            write(output);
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

    internal static void WriteTo(Stream output, PackRequest request)
    {
        var manifest = BuildManifest(request);
        using var encoder = new PackageBlockEncoder(request, BlockCount(request.Image, manifest.Length));
        WriteBlocks(output, encoder, request.Image, manifest);
    }

    internal static int GetPackageLength(IReadOnlyList<ImageSegment> image)
    {
        var manifestLength = ManifestLayout.Length(image.Count);
        return checked((int)BlockCount(image, manifestLength) * Uf2Format.BlockSize);
    }

    private static uint BlockCount(IReadOnlyList<ImageSegment> image, int manifestLength)
    {
        long count = ChunkCount(manifestLength, ManifestChunk);
        foreach (var region in image)
            count += ChunkCount(region.Data.Length, ImageChunk);
        return checked((uint)count);
    }

    private static void WriteBlocks(Stream output, PackageBlockEncoder encoder,
        IReadOnlyList<ImageSegment> image, byte[] manifest)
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

    private static byte[] BuildManifest(PackRequest request)
    {
        Validate(request.Encryption, request.MasterKeyId, request.MasterKey);
        return ManifestBuilder.Build(request.Image, request.Metadata, request.SigningKey);
    }

    internal static void Validate(Suf2EncryptionMode encryption, uint? masterKeyId, byte[]? masterKey)
    {
        if (!Enum.IsDefined(encryption))
            throw new ArgumentException("Unsupported encryption mode.");
        if (encryption == Suf2EncryptionMode.None &&
            (masterKey is not null || masterKeyId.HasValue))
            throw new ArgumentException("Master-key options require encryption.");
        if (encryption != Suf2EncryptionMode.None &&
            (masterKey is not { Length: 32 } || !masterKey.Any(b => b != 0) ||
             masterKeyId is null or 0))
            throw new ArgumentException("Encryption needs a nonzero master key and master-key ID.");
    }
}

using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Suf2.Input;

namespace Suf2.Output;

internal sealed record ManifestMetadata(string Product, string Creator, uint KeyId,
    ulong Timestamp, uint SecurityVersion, uint Family);

internal static class ManifestBuilder
{
    private static readonly BigInteger Order = new(
        Convert.FromHexString("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"),
        isUnsigned: true, isBigEndian: true);

    internal static byte[] Name(string value, int maximum, string name)
    {
        if (value.Length > maximum || value.Any(c => c is < ' ' or > '~'))
            throw new ArgumentException($"{name} must contain at most {maximum} printable ASCII characters");
        return Encoding.ASCII.GetBytes(value);
    }

    internal static byte[] Build(IReadOnlyList<Segment> image, ManifestMetadata metadata, ECDsa key)
    {
        if (image.Count == 0 || metadata.KeyId == 0)
            throw new ArgumentException("A manifest needs regions and a nonzero signing-key ID.");
        var manifest = new byte[checked(120 + 40 * image.Count)];
        "SUF2"u8.CopyTo(manifest);
        Name(metadata.Product, 12, "Product name").CopyTo(manifest, 4);
        Put(manifest, 16, metadata.KeyId);
        Put(manifest, 20, (uint)image.Count);
        BinaryPrimitives.WriteUInt64LittleEndian(manifest.AsSpan(24, 8), metadata.Timestamp);
        Name(metadata.Creator, 15, "Creator").CopyTo(manifest, 32);
        Put(manifest, 48, metadata.SecurityVersion);
        Put(manifest, 52, metadata.Family);
        for (var index = 0; index < image.Count; index++)
        {
            var region = image[index];
            var offset = 56 + 40 * index;
            Put(manifest, offset, checked((uint)region.Address));
            Put(manifest, offset + 4, (uint)region.Data.Length);
            SHA256.HashData(region.Data).CopyTo(manifest, offset + 8);
        }
        var signed = new byte[manifest.Length - 64 + 21];
        "SUF2-REGION-MANIFEST\0"u8.CopyTo(signed);
        manifest.AsSpan(0, manifest.Length - 64).CopyTo(signed.AsSpan(21));
        var signature = key.SignData(signed, HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        if (signature.Length != 64)
            throw new CryptographicException();
        var r = new BigInteger(signature.AsSpan(0, 32), isUnsigned: true, isBigEndian: true);
        var s = new BigInteger(signature.AsSpan(32, 32), isUnsigned: true, isBigEndian: true);
        if (r <= 0 || r >= Order || s <= 0 || s >= Order)
            throw new CryptographicException();
        if (s > Order / 2)
        {
            var lowS = (Order - s).ToByteArray(isUnsigned: true, isBigEndian: true);
            signature.AsSpan(32, 32).Clear();
            lowS.CopyTo(signature, 64 - lowS.Length);
        }
        signature.CopyTo(manifest, manifest.Length - 64);
        return manifest;
    }

    private static void Put(byte[] bytes, int offset, uint value) =>
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(offset, 4), value);
}

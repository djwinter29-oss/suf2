// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using Suf2.Format;
using Suf2.Input.Regions;

namespace Suf2.Packaging;

internal sealed record ManifestMetadata(string Product, string Creator, uint KeyId,
    ulong Timestamp, uint SecurityVersion, uint Family);

internal static class ManifestBuilder
{
    private static readonly BigInteger Order = new(
        Convert.FromHexString("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"),
        isUnsigned: true, isBigEndian: true);

    internal static byte[] Build(IReadOnlyList<ImageSegment> image, ManifestMetadata metadata, ECDsa key)
    {
        if (image.Count == 0 || metadata.KeyId == 0)
            throw new ArgumentException("A manifest needs regions and a nonzero signing-key ID.");
        var manifest = new byte[ManifestLayout.Length(image.Count)];
        "SUF2"u8.CopyTo(manifest);
        ManifestFields.Ascii(metadata.Product, ManifestLayout.ProductMaxLength, "Product name")
            .CopyTo(manifest, ManifestLayout.ProductOffset);
        Put(manifest, ManifestLayout.KeyIdOffset, metadata.KeyId);
        Put(manifest, ManifestLayout.RegionCountOffset, (uint)image.Count);
        BinaryPrimitives.WriteUInt64LittleEndian(manifest.AsSpan(ManifestLayout.TimestampOffset, 8), metadata.Timestamp);
        ManifestFields.Ascii(metadata.Creator, ManifestLayout.CreatorMaxLength, "Creator")
            .CopyTo(manifest, ManifestLayout.CreatorOffset);
        Put(manifest, ManifestLayout.SecurityVersionOffset, metadata.SecurityVersion);
        Put(manifest, ManifestLayout.FamilyOffset, metadata.Family);
        for (var index = 0; index < image.Count; index++)
        {
            var region = image[index];
            var offset = ManifestLayout.HeaderLength + ManifestLayout.RegionEntryLength * index;
            Put(manifest, offset, checked((uint)region.Address));
            Put(manifest, offset + ManifestLayout.RegionLengthOffset, (uint)region.Data.Length);
            SHA256.HashData(region.Data).CopyTo(manifest, offset + ManifestLayout.RegionHashOffset);
        }
        var signed = new byte[manifest.Length - ManifestLayout.SignatureLength + 21];
        "SUF2-REGION-MANIFEST\0"u8.CopyTo(signed);
        manifest.AsSpan(0, manifest.Length - ManifestLayout.SignatureLength).CopyTo(signed.AsSpan(21));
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
        signature.CopyTo(manifest, manifest.Length - ManifestLayout.SignatureLength);
        return manifest;
    }

    private static void Put(byte[] bytes, int offset, uint value) =>
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(offset, 4), value);
}

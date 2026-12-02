// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Numerics;
using System.Security.Cryptography;
using Suf2.Input.Regions;
using Suf2.Packaging;
using Xunit;

namespace Suf2.Core.Tests.Packaging;

public sealed class ManifestBuilderTests
{
    [Fact]
    public void Manifest_is_signed_with_a_low_s_signature_and_rejects_bad_metadata()
    {
        var regions = ImageRegionNormalizer.Normalize([new ImageSegment(0, [1, 2, 3])]);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var metadata = new ManifestMetadata("", "", uint.MaxValue, 0, 0, 0);
        var manifest = ManifestBuilder.Build(regions, metadata, key);
        Assert.Equal(120 + 40, manifest.Length);
        var signature = manifest.AsSpan(manifest.Length - 64);
        var order = new BigInteger(Convert.FromHexString(
            "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"),
            isUnsigned: true, isBigEndian: true);
        var s = new BigInteger(signature[32..], isUnsigned: true, isBigEndian: true);
        Assert.True(s > BigInteger.Zero && s <= (order - BigInteger.One) / 2);
        Assert.True(key.VerifyData(
            [.. "SUF2-REGION-MANIFEST\0"u8.ToArray(), .. manifest[..^64]], signature,
            HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        Assert.Throws<ArgumentException>(() => ManifestBuilder.Build(regions, metadata with { KeyId = 0 }, key));
        Assert.Throws<ArgumentException>(() => ManifestBuilder.Build(regions, metadata with { Product = new string('a', 13) }, key));
    }
}

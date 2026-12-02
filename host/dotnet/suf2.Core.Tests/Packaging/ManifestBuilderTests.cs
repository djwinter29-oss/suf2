// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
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
        var options = PackageTestOptions.Parse();
        var metadata = new ManifestMetadata(options.Product, options.Creator, options.KeyId,
            options.Timestamp, options.SecurityVersion, options.Family);
        var manifest = ManifestBuilder.Build(regions, metadata, key);
        Assert.Equal(120 + 40, manifest.Length);
        var signature = manifest.AsSpan(manifest.Length - 64);
        Assert.True(key.VerifyData(
            [.. "SUF2-REGION-MANIFEST\0"u8.ToArray(), .. manifest[..^64]], signature,
            HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        Assert.Throws<ArgumentException>(() => ManifestBuilder.Build(regions, metadata with { KeyId = 0 }, key));
        Assert.Throws<ArgumentException>(() => ManifestBuilder.Build(regions, metadata with { Product = new string('a', 13) }, key));
    }
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
namespace Suf2.App.Building;

internal sealed record PackageRegion(uint Address, int Length);

internal sealed record PackagePreview(
    Suf2Package Package,
    string SuggestedFileName,
    Suf2PackageMetadata Metadata,
    IReadOnlyList<PackageRegion> Regions,
    Suf2EncryptionMode Encryption,
    uint? MasterKeyId)
{
    internal long ImageBytes => Regions.Sum(region => (long)region.Length);
}

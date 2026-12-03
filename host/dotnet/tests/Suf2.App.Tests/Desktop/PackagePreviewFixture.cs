// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Security.Cryptography;
using Suf2.App.Workflows.Packaging;

namespace Suf2.App.Tests.Desktop;

internal static class PackagePreviewFixture
{
    internal static PackagePreview Preview(Suf2EncryptionMode encryption = Suf2EncryptionMode.None) =>
        Preview(
            [new FirmwareRegion(0x1000, new byte[] { 1, 2 }), new FirmwareRegion(0x2000, new byte[] { 3, 4, 5 })],
            encryption);

    internal static PackagePreview Preview(IReadOnlyList<FirmwareRegion> regions,
        Suf2EncryptionMode encryption = Suf2EncryptionMode.None)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var master = new Suf2MasterKey(Enumerable.Range(1, 32).Select(value => (byte)value).ToArray());
        var metadata = new Suf2PackageMetadata("product", "creator", 7, 42, 3, 0x1234);
        var options = new Suf2PackOptions(regions, metadata, key)
        {
            Encryption = encryption,
            MasterKey = encryption == Suf2EncryptionMode.None ? null : master,
            MasterKeyId = encryption == Suf2EncryptionMode.None ? null : 8U
        };
        return new PackagePreview(Suf2Packer.Build(options), "firmware.suf2", metadata,
            regions.Select(region => new PackageRegion(region.Address, region.Data.Length)).ToArray(),
            encryption, options.MasterKeyId);
    }
}

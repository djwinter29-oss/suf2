// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
namespace Suf2.App.Building;

internal static class PackageBuildService
{
    internal static PackageBuildResult Build(PackageBuildRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var image = request.BaseAddress is { } baseAddress
            ? FirmwareImageReader.Load(request.InputPath, baseAddress, request.EndAddress, request.FillByte)
            : FirmwareImageReader.Load(request.InputPath);
        using var signingKey = Suf2KeyReader.LoadSigningKey(request.SigningKeyPath);
        using var masterKey = request.MasterKeyPath is { } path
            ? Suf2KeyReader.LoadMasterKey(path) : null;
        var metadata = request.Metadata;
        var options = new Suf2PackOptions(image, metadata.ProductName, metadata.SigningKeyId,
            metadata.FamilyId, signingKey)
        {
            SecurityVersion = metadata.SecurityVersion,
            Timestamp = metadata.Timestamp,
            Creator = metadata.Creator,
            Encryption = request.Encryption,
            MasterKey = masterKey,
            MasterKeyId = request.MasterKeyId
        };
        Suf2Packer.WriteExclusive(request.OutputPath, options);
        return new PackageBuildResult(request.OutputPath,
            image.Sum(region => (long)region.Data.Length), image.Count, request.Encryption);
    }
}

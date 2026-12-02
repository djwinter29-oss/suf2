// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
namespace Suf2.Packaging;

internal sealed record PackageBuildResult(
    string OutputPath,
    long ImageBytes,
    int RegionCount,
    Suf2EncryptionMode Encryption);

internal static class PackageBuildService
{
    internal static PackageBuildResult Build(PackageBuildRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        var image = request.BaseAddress is { } baseAddress
            ? FirmwareImageReader.Load(request.InputPath, baseAddress, request.EndAddress, request.FillByte)
            : FirmwareImageReader.Load(request.InputPath);
        using var signingKey = Suf2KeyReader.LoadSigningKey(request.SigningKeyPath);
        Suf2MasterKey? masterKey = null;
        try
        {
            if (request.MasterKeyPath is not null)
                masterKey = Suf2KeyReader.LoadMasterKey(request.MasterKeyPath);
            var options = new Suf2PackOptions(image, request.ProductName, request.SigningKeyId,
                request.FamilyId, signingKey)
            {
                SecurityVersion = request.SecurityVersion,
                Timestamp = request.Timestamp,
                Creator = request.Creator,
                Encryption = request.Encryption,
                MasterKey = masterKey,
                MasterKeyId = request.MasterKeyId
            };
            Suf2Packer.WriteExclusive(request.OutputPath, options);
            return new PackageBuildResult(request.OutputPath,
                image.Sum(region => (long)region.Data.Length), image.Count, request.Encryption);
        }
        finally
        {
            masterKey?.Dispose();
        }
    }
}

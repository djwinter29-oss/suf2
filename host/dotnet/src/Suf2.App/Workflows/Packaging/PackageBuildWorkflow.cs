// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
namespace Suf2.App.Workflows.Packaging;

internal static class PackageBuildWorkflow
{
    internal static PackagePreview Build(PackageBuildRequest request) =>
        Build(request, (options, image) => new PackagePreview(Suf2Packer.Build(options),
            Path.GetFileNameWithoutExtension(request.InputPath) + ".suf2",
            request.Metadata,
            Array.AsReadOnly(image.Select(region => new PackageRegion(region.Address, region.Data.Length)).ToArray()),
            request.Encryption, request.MasterKeyId));

    internal static PackageFileResult BuildToFile(PackageBuildRequest request, string outputPath) =>
        Build(request, (options, image) =>
        {
            Suf2Packer.WriteExclusive(outputPath, options);
            return new PackageFileResult(outputPath,
                image.Sum(region => (long)region.Data.Length), image.Count, request.Encryption);
        });

    private static T Build<T>(PackageBuildRequest request,
        Func<Suf2PackOptions, IReadOnlyList<FirmwareRegion>, T> build)
    {
        ArgumentNullException.ThrowIfNull(request);
        var image = request.BaseAddress is { } baseAddress
            ? FirmwareImageReader.Load(request.InputPath, baseAddress, request.EndAddress, request.FillByte)
            : FirmwareImageReader.Load(request.InputPath);
        using var signingKey = Suf2KeyReader.LoadSigningKey(request.SigningKeyPath);
        using var masterKey = request.MasterKeyPath is { } path
            ? Suf2KeyReader.LoadMasterKey(path) : null;
        var options = new Suf2PackOptions(image, request.Metadata, signingKey)
        {
            Encryption = request.Encryption,
            MasterKey = masterKey,
            MasterKeyId = request.MasterKeyId
        };
        return build(options, image);
    }
}

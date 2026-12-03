// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Globalization;
using Suf2.App.Workflows.Packaging;

namespace Suf2.App.Desktop;

internal static class FirmwareBuilderInputMapper
{
    internal static PackageBuildRequest CreateRequest(FirmwareBuilderFormValues values)
    {
        ArgumentNullException.ThrowIfNull(values);
        if (values.EncryptionMode is not { } encryption || !Enum.IsDefined(encryption))
            throw new ArgumentException("Choose a valid encryption mode.");
        var includeMasterKey = encryption != Suf2EncryptionMode.None;
        var input = new PackageBuildInput
        {
            InputPath = values.InputPath,
            SigningKeyPath = values.SigningKeyPath,
            ProductName = values.ProductName,
            SigningKeyId = KeyId(values.SigningKeyId, "signing-key ID"),
            FamilyId = values.FamilyId,
            BaseAddress = IsBinaryInput(values.InputPath) ? values.BaseAddress : null,
            SecurityVersion = values.SecurityVersion,
            Timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture),
            Creator = values.Creator,
            Encryption = encryption,
            MasterKeyPath = includeMasterKey ? Optional(values.MasterKeyPath) : null,
            MasterKeyId = includeMasterKey ? KeyId(values.MasterKeyId, "master-key ID") : null
        };
        return PackageBuildRequest.Parse(input);
    }

    internal static bool IsBinaryInput(string path) =>
        string.Equals(Path.GetExtension(path), ".bin", StringComparison.OrdinalIgnoreCase);

    private static string KeyId(string value, string name) =>
        string.IsNullOrWhiteSpace(value)
            ? throw new ArgumentException($"Choose a {name}.")
            : value;

    private static string? Optional(string value) => value.Length == 0 ? null : value;
}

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
        var encryption = values.EncryptionModeIndex switch
        {
            0 => Suf2EncryptionMode.None,
            1 => Suf2EncryptionMode.Firmware,
            2 => Suf2EncryptionMode.All,
            _ => throw new ArgumentException("Choose a valid encryption mode.")
        };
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

    private static string KeyId(int? value, string name) =>
        value is >= 1 and <= 10
            ? value.Value.ToString(CultureInfo.InvariantCulture)
            : throw new ArgumentException($"Choose a {name} between 1 and 10.");

    private static string? Optional(string value) => value.Length == 0 ? null : value;
}

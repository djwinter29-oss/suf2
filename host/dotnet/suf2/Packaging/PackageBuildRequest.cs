// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Globalization;
using Suf2.Format;

namespace Suf2.Packaging;

internal sealed record PackageBuildInput(
    string InputPath,
    string OutputPath,
    string SigningKeyPath,
    string ProductName,
    string SigningKeyId,
    string FamilyId,
    string? BaseAddress,
    string? EndAddress,
    string? FillByte,
    string SecurityVersion,
    string Timestamp,
    string Creator,
    Suf2EncryptionMode Encryption,
    string? MasterKeyPath,
    string? MasterKeyId);

internal sealed record PackageBuildRequest(
    string InputPath,
    string OutputPath,
    string SigningKeyPath,
    string ProductName,
    uint SigningKeyId,
    uint FamilyId,
    uint? BaseAddress,
    ulong? EndAddress,
    byte? FillByte,
    uint SecurityVersion,
    ulong Timestamp,
    string Creator,
    Suf2EncryptionMode Encryption,
    string? MasterKeyPath,
    uint? MasterKeyId)
{
    private const ulong AddressLimit = (ulong)uint.MaxValue + 1;

    internal static PackageBuildRequest Parse(PackageBuildInput input)
    {
        ArgumentNullException.ThrowIfNull(input);
        var inputPath = Required(input.InputPath, "--input");
        var outputPath = Required(input.OutputPath, "--output");
        var signingKeyPath = Required(input.SigningKeyPath, "--key");
        var product = input.ProductName
            ?? throw new ArgumentException("Missing --product.");
        ManifestFields.Ascii(product, ManifestLayout.ProductMaxLength, "Product name");
        var signingKeyId = (uint)Number(input.SigningKeyId, uint.MaxValue, "signing-key ID");
        if (signingKeyId == 0)
            throw new ArgumentException("Signing-key ID must be nonzero.");
        var familyId = (uint)Number(input.FamilyId, uint.MaxValue, "family");
        var securityVersion = (uint)Number(input.SecurityVersion, uint.MaxValue, "security version");
        var timestamp = Number(input.Timestamp, ulong.MaxValue, "timestamp");
        var creator = input.Creator
            ?? throw new ArgumentException("Creator must not be null.");
        ManifestFields.Ascii(creator, ManifestLayout.CreatorMaxLength, "Creator");
        if (!Enum.IsDefined(input.Encryption))
            throw new ArgumentException("Encryption mode is unsupported.");

        string? masterKeyPath = null;
        uint? masterKeyId = null;
        if (input.Encryption == Suf2EncryptionMode.None)
        {
            if (input.MasterKeyPath is not null || input.MasterKeyId is not null)
                throw new ArgumentException("Master-key options require --encrypt firmware or all.");
        }
        else
        {
            masterKeyPath = Required(input.MasterKeyPath, "--master-key");
            masterKeyId = (uint)Number(Required(input.MasterKeyId, "--master-key-id"),
                uint.MaxValue, "master-key ID");
            if (masterKeyId == 0)
                throw new ArgumentException("Master-key ID must be nonzero.");
        }

        uint? baseAddress = input.BaseAddress is null
            ? null : (uint)Number(input.BaseAddress, uint.MaxValue, "base");
        if (!baseAddress.HasValue &&
            string.Equals(Path.GetExtension(inputPath), ".bin", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("BIN input requires an explicit base address.");
        ulong? endAddress = input.EndAddress is null
            ? null : Number(input.EndAddress, AddressLimit, "end");
        byte? fillByte = input.FillByte is null
            ? null : (byte)Number(input.FillByte, byte.MaxValue, "fill");
        if (fillByte.HasValue && !endAddress.HasValue)
            throw new ArgumentException("--fill requires --end.");
        if (endAddress.HasValue && !fillByte.HasValue)
            throw new ArgumentException("--end requires --fill.");
        if (endAddress.HasValue && !baseAddress.HasValue)
            throw new ArgumentException("Gap filling requires an explicit base address.");
        if (endAddress.HasValue && endAddress.Value <= baseAddress)
            throw new ArgumentException("--end must be greater than --base.");

        return new PackageBuildRequest(inputPath, outputPath, signingKeyPath, product,
            signingKeyId, familyId, baseAddress, endAddress, fillByte, securityVersion,
            timestamp, creator, input.Encryption, masterKeyPath, masterKeyId);
    }

    private static string Required(string? value, string option) =>
        string.IsNullOrWhiteSpace(value)
            ? throw new ArgumentException($"Missing {option}.")
            : value;

    private static ulong Number(string? text, ulong max, string name)
    {
        var valueText = text ?? "";
        var hex = valueText.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
        var digits = hex ? valueText[2..] : valueText;
        if (digits.Length == 0 || !digits.All(c => hex ? Uri.IsHexDigit(c) : c is >= '0' and <= '9') ||
            !ulong.TryParse(digits, hex ? NumberStyles.AllowHexSpecifier : NumberStyles.None,
                CultureInfo.InvariantCulture, out var value) || value > max)
            throw new ArgumentException($"Invalid {name} value.");
        return value;
    }
}

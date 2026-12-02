// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Suf2.WireFormat;

namespace Suf2;

/// <summary>Validated immutable metadata covered by a package's manifest signature.</summary>
public sealed record Suf2PackageMetadata
{
    /// <summary>Creates signed package metadata without loading an image or signing key.</summary>
    /// <param name="productName">The printable ASCII product label.</param>
    /// <param name="creator">The printable ASCII creator label.</param>
    /// <param name="signingKeyId">The nonzero provisioned signing-key identifier.</param>
    /// <param name="timestamp">The signed UTC Unix timestamp in seconds.</param>
    /// <param name="securityVersion">The signed product security version.</param>
    /// <param name="familyId">The target UF2 family identifier.</param>
    /// <exception cref="ArgumentException">A text field is invalid or the signing-key ID is zero.</exception>
    public Suf2PackageMetadata(string productName, string creator, uint signingKeyId,
        ulong timestamp, uint securityVersion, uint familyId)
    {
        ValidateText(productName, ManifestLayout.ProductMaxLength, "Product name");
        ValidateText(creator, ManifestLayout.CreatorMaxLength, "Creator");
        if (signingKeyId == 0)
            throw new ArgumentException("Signing-key ID must be nonzero.");
        ProductName = productName;
        Creator = creator;
        SigningKeyId = signingKeyId;
        Timestamp = timestamp;
        SecurityVersion = securityVersion;
        FamilyId = familyId;
    }

    /// <summary>Gets the product label.</summary>
    public string ProductName { get; }
    /// <summary>Gets the creator label.</summary>
    public string Creator { get; }
    /// <summary>Gets the provisioned signing-key identifier.</summary>
    public uint SigningKeyId { get; }
    /// <summary>Gets the UTC Unix timestamp in seconds.</summary>
    public ulong Timestamp { get; }
    /// <summary>Gets the product security version.</summary>
    public uint SecurityVersion { get; }
    /// <summary>Gets the target UF2 family identifier.</summary>
    public uint FamilyId { get; }

    private static void ValidateText(string value, int maximum, string name)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length > maximum || value.Any(c => c is < ' ' or > '~'))
            throw new ArgumentException($"{name} must contain at most {maximum} printable ASCII characters");
    }
}

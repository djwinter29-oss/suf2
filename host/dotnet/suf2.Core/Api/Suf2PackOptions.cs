using System.Security.Cryptography;

namespace Suf2;

/// <summary>Metadata, signing credentials, image regions, and optional encryption settings.</summary>
public sealed class Suf2PackOptions
{
    /// <summary>Creates package options for the supplied firmware regions and signing key.</summary>
    /// <param name="regions">Firmware ranges with physical execution addresses.</param>
    /// <param name="productName">Printable ASCII product label of at most 12 characters.</param>
    /// <param name="signingKeyId">Nonzero signing-key identifier provisioned on the receiver.</param>
    /// <param name="familyId">Target UF2 family identifier.</param>
    /// <param name="signingKey">P-256 signing key. The caller retains ownership.</param>
    public Suf2PackOptions(IReadOnlyList<FirmwareRegion> regions, string productName,
        uint signingKeyId, uint familyId, ECDsa signingKey)
    {
        ArgumentNullException.ThrowIfNull(regions);
        ArgumentNullException.ThrowIfNull(productName);
        ArgumentNullException.ThrowIfNull(signingKey);
        Regions = Array.AsReadOnly(regions.ToArray());
        ProductName = productName;
        SigningKeyId = signingKeyId;
        FamilyId = familyId;
        SigningKey = signingKey;
    }

    /// <summary>Gets a snapshot of the supplied region list.</summary>
    public IReadOnlyList<FirmwareRegion> Regions { get; }

    /// <summary>Gets the product label covered by the signature.</summary>
    public string ProductName { get; }

    /// <summary>Gets the provisioned signing-key identifier covered by the signature.</summary>
    public uint SigningKeyId { get; }

    /// <summary>Gets the target UF2 family identifier.</summary>
    public uint FamilyId { get; }

    /// <summary>Gets the P-256 signing key. The caller must dispose it.</summary>
    public ECDsa SigningKey { get; }

    /// <summary>Gets or initializes the signed product security version. Defaults to zero.</summary>
    public uint SecurityVersion { get; init; }

    /// <summary>Gets or initializes the signed UTC Unix timestamp in seconds. Defaults to zero.</summary>
    public ulong Timestamp { get; init; }

    /// <summary>Gets or initializes the signed printable ASCII creator label. Defaults to empty.</summary>
    public string Creator { get; init; } = "";

    /// <summary>Gets or initializes the encryption mode. Defaults to <see cref="Suf2EncryptionMode.None"/>.</summary>
    public Suf2EncryptionMode Encryption { get; init; }

    /// <summary>
    /// Gets or initializes the 32-byte master key. The packer copies and clears its working copy;
    /// the caller remains responsible for protecting and clearing this source array, and must not
    /// mutate it while a pack operation is running.
    /// </summary>
    public byte[]? MasterKey { get; init; }

    /// <summary>Gets or initializes the nonzero receiver-provisioned master-key identifier.</summary>
    public uint? MasterKeyId { get; init; }
}

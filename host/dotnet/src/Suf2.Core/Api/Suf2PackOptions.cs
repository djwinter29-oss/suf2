// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Security.Cryptography;
using Suf2.Input.Regions;
using Suf2.Keys;
using Suf2.Packaging;

namespace Suf2;

/// <summary>Metadata, signing credentials, image regions, and optional encryption settings.</summary>
public sealed class Suf2PackOptions
{
    private readonly Suf2PackageMetadata? _metadata;

    /// <summary>Creates package options using already validated signed metadata.</summary>
    /// <param name="regions">Firmware ranges with physical execution addresses.</param>
    /// <param name="metadata">Validated metadata covered by the manifest signature.</param>
    /// <param name="signingKey">P-256 signing key. The caller retains ownership.</param>
    /// <remarks>Metadata initializers override supplied values and are validated before packing.</remarks>
    public Suf2PackOptions(IReadOnlyList<FirmwareRegion> regions, Suf2PackageMetadata metadata,
        ECDsa signingKey)
        : this(regions, (metadata ?? throw new ArgumentNullException(nameof(metadata))).ProductName,
            metadata.SigningKeyId, metadata.FamilyId, signingKey)
    {
        _metadata = metadata;
        SecurityVersion = metadata.SecurityVersion;
        Timestamp = metadata.Timestamp;
        Creator = metadata.Creator;
    }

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

    /// <summary>Gets or initializes the signed security version, using supplied metadata or defaulting to zero.</summary>
    public uint SecurityVersion { get; init; }

    /// <summary>Gets or initializes signed UTC Unix seconds, using supplied metadata or defaulting to zero.</summary>
    public ulong Timestamp { get; init; }

    /// <summary>Gets or initializes the signed ASCII creator, using supplied metadata or defaulting to empty.</summary>
    public string Creator { get; init; } = "";

    /// <summary>Gets or initializes the encryption mode. Defaults to <see cref="Suf2EncryptionMode.None"/>.</summary>
    public Suf2EncryptionMode Encryption { get; init; }

    /// <summary>
    /// Gets or initializes the master key. The caller owns it and must keep it undisposed until the
    /// pack operation returns.
    /// </summary>
    public Suf2MasterKey? MasterKey { get; init; }

    /// <summary>Gets or initializes the nonzero receiver-provisioned master-key identifier.</summary>
    public uint? MasterKeyId { get; init; }

    internal PackRequest CreateRequest()
    {
        SigningKeyReader.ValidateCurve(SigningKey);
        var masterKey = MasterKey?.Buffer;
        Suf2PackageWriter.Validate(Encryption, MasterKeyId, masterKey);
        var segments = new List<ImageSegment>(Regions.Count);
        foreach (var region in Regions)
        {
            ArgumentNullException.ThrowIfNull(region);
            segments.Add(new ImageSegment(region.Address, region.Buffer));
        }
        var metadata = _metadata is { } supplied &&
            supplied.Creator == Creator && supplied.Timestamp == Timestamp &&
            supplied.SecurityVersion == SecurityVersion
            ? supplied
            : new Suf2PackageMetadata(ProductName, Creator, SigningKeyId, Timestamp,
                SecurityVersion, FamilyId);
        return new PackRequest(ImageRegionNormalizer.Normalize(segments), metadata, SigningKey,
            Encryption, MasterKeyId, masterKey);
    }
}

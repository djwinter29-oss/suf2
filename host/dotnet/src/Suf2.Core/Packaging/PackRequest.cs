// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Security.Cryptography;
using Suf2.Input.Regions;

namespace Suf2.Packaging;

internal sealed record PackRequest(
    IReadOnlyList<ImageSegment> Image, Suf2PackageMetadata Metadata, ECDsa SigningKey,
    Suf2EncryptionMode Encryption, uint? MasterKeyId, byte[]? MasterKey)
{
    internal uint Family => Metadata.FamilyId;
}

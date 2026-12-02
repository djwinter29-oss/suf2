// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
namespace Suf2.WireFormat;

internal static class ManifestLayout
{
    internal const int ProductOffset = 4;
    internal const int ProductMaxLength = 12;
    internal const int KeyIdOffset = 16;
    internal const int RegionCountOffset = 20;
    internal const int TimestampOffset = 24;
    internal const int CreatorOffset = 32;
    internal const int CreatorMaxLength = 15;
    internal const int SecurityVersionOffset = 48;
    internal const int FamilyOffset = 52;
    internal const int HeaderLength = 56;
    internal const int RegionEntryLength = 40;
    internal const int RegionLengthOffset = 4;
    internal const int RegionHashOffset = 8;
    internal const int SignatureLength = 64;

    internal static int Length(int regionCount) =>
        checked(HeaderLength + RegionEntryLength * regionCount + SignatureLength);
}

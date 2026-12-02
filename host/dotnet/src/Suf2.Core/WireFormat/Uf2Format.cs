// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
namespace Suf2.WireFormat;

internal static class Uf2Format
{
    internal const int BlockSize = 512;
    internal const uint MagicStart0 = 0x0A324655;
    internal const uint MagicStart1 = 0x9E5D5157;
    internal const uint MagicEnd = 0x0AB16F30;
    internal const uint FamilyIdFlag = 0x2000;
    internal const uint Suf2Family = 0x1E0424ED;
    internal const int PayloadOffset = 32;
    internal const int EndMagicOffset = BlockSize - 4;
    internal const int MaxPayload = EndMagicOffset - PayloadOffset;
}

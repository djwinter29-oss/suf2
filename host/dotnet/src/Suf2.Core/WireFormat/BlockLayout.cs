// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
namespace Suf2.WireFormat;

internal static class BlockLayout
{
    internal const uint MagicStart = 0x32465553;
    internal const uint OuterFlags = 0x2001;
    internal const int OuterFlagsOffset = 8;
    internal const int TargetOffset = 12;
    internal const int SizeOffset = 16;
    internal const int NumberOffset = 20;
    internal const int TotalOffset = 24;
    internal const int FamilyOffset = 28;
    internal const int UsefulOffset = 32;
    internal const int FlagsOffset = 36;
    internal const uint EncryptedFlag = 1;
    internal const int MasterKeyIdOffset = 40;
    internal const int SaltOffset = 44;
    internal const int SaltLength = 16;
    internal const int TagOffset = 60;
    internal const int TagLength = 16;
    internal const int DataOffset = 76;
    internal const int HeaderLength = 44;
    internal const int NonceLength = 12;
}

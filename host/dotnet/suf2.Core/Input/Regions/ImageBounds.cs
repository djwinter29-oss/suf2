// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
namespace Suf2.Input.Regions;

internal static class ImageBounds
{
    internal const int MaxLoadedImageBytes = 16 * 1024 * 1024;
    internal const int MaxIntelHexInputBytes = 64 * 1024 * 1024;
    internal const int MaxElfInputBytes = 64 * 1024 * 1024;
    internal const ulong AddressLimit = 1UL << 32;
    internal const int MaxHexSegments = 16_384;
    internal const int MaxRegions = 1_024;
}

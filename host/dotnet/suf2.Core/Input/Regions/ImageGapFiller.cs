// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
namespace Suf2.Input.Regions;

internal static class ImageGapFiller
{
    internal static List<ImageSegment> Fill(List<ImageSegment> regions, uint? baseAddress, ulong? end, byte? fill)
    {
        if (!end.HasValue && !fill.HasValue)
            return regions;
        if (end is not { } endAddress || fill is not { } fillByte)
            throw new ArgumentException("Gap filling requires both an end address and a fill byte.");
        var fillBase = baseAddress ?? checked((uint)regions[0].Address);
        if (endAddress < regions[^1].Address + (ulong)regions[^1].Data.Length || endAddress > ImageBounds.AddressLimit)
            throw new ArgumentException("Selected range would discard loaded bytes.");
        if (endAddress <= fillBase)
            throw new ArgumentException("The end address must be greater than the base address.");
        var length = endAddress - fillBase;
        if (length is 0 or > ImageBounds.MaxLoadedImageBytes)
            throw new ArgumentException("Image must contain 1 byte to 16 MiB.");
        var image = new byte[(int)length];
        Array.Fill(image, fillByte);
        foreach (var segment in regions)
            segment.Data.CopyTo(image, (int)(segment.Address - fillBase));
        return [new ImageSegment(fillBase, image)];
    }
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
namespace Suf2.Input.Regions;

internal static class ImageGapFiller
{
    internal static List<ImageSegment> Fill(List<ImageSegment> regions, uint? baseAddress, ulong? end, byte? fill)
    {
        ValidateOptions(baseAddress, end, fill);
        if (end is not { } endAddress || fill is not { } fillByte)
            return regions;
        var fillBase = baseAddress ?? checked((uint)regions[0].Address);
        if (!baseAddress.HasValue)
            ValidateOptions(fillBase, end, fill);
        if (endAddress < regions[^1].Address + (ulong)regions[^1].Data.Length)
            throw new ArgumentException("Selected range would discard loaded bytes.");
        var length = endAddress - fillBase;
        var image = new byte[(int)length];
        Array.Fill(image, fillByte);
        foreach (var segment in regions)
            segment.Data.CopyTo(image, (int)(segment.Address - fillBase));
        return [new ImageSegment(fillBase, image)];
    }

    internal static void ValidateOptions(uint? baseAddress, ulong? end, byte? fill)
    {
        if (end.HasValue != fill.HasValue)
            throw new ArgumentException("Gap filling requires both an end address and a fill byte.");
        if (end is not { } endAddress)
            return;
        if (endAddress > ImageBounds.AddressLimit)
            throw new ArgumentException("The end address exceeds the 32-bit address space.");
        if (baseAddress is not { } start)
            return;
        if (endAddress <= start)
            throw new ArgumentException("The end address must be greater than the base address.");
        if (endAddress - start > ImageBounds.MaxLoadedImageBytes)
            throw new ArgumentException("Image must contain 1 byte to 16 MiB.");
    }
}

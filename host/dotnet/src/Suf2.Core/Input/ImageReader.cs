// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Suf2.Input.Formats;
using Suf2.Input.Regions;

namespace Suf2.Input;

internal static class ImageReader
{
    internal static List<ImageSegment> Read(string input, uint? baseAddress, ulong? end, byte? fill)
    {
        ImageGapFiller.ValidateOptions(baseAddress, end, fill);
        List<ImageSegment> segments = Path.GetExtension(input).ToLowerInvariant() switch
        {
            ".bin" => BinImageReader.Read(input,
                baseAddress ?? throw new ArgumentException("BIN input requires an explicit base address.")),
            ".hex" => IntelHexImageReader.Read(input),
            ".elf" => ElfImageReader.Read(input),
            ".uf2" => Uf2ImageReader.Read(input),
            _ => throw new ArgumentException("Input extension must be .bin, .hex, .elf or .uf2.")
        };
        var regions = ImageRegionNormalizer.Normalize(segments);
        if (baseAddress.HasValue && regions[0].Address != baseAddress.Value)
            throw new ArgumentException("The base address must equal the lowest loaded physical address.");
        return ImageGapFiller.Fill(regions, baseAddress, end, fill);
    }
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
namespace Suf2.Input.Regions;

internal static class ImageRegionNormalizer
{
    internal static List<ImageSegment> Normalize(List<ImageSegment> segments)
    {
        if (segments.Count == 0)
            throw new ArgumentException("Input has no loaded bytes.");
        segments.Sort((a, b) => a.Address.CompareTo(b.Address));
        ulong previousEnd = 0;
        ulong total = 0;
        foreach (var segment in segments)
        {
            if (segment.Data.Length == 0 || segment.Address >= ImageBounds.AddressLimit ||
                (ulong)segment.Data.Length > ImageBounds.AddressLimit - segment.Address)
                throw new ArgumentException("Loaded region is empty or overflows 32 bits.");
            if (segment.Address < previousEnd)
                throw new ArgumentException("Overlapping loaded segments are not permitted.");
            previousEnd = segment.Address + (ulong)segment.Data.Length;
            total += (ulong)segment.Data.Length;
            if (total > ImageBounds.MaxLoadedImageBytes)
                throw new ArgumentException("Loaded image exceeds 16 MiB.");
        }
        var regions = new List<ImageSegment>();
        for (var first = 0; first < segments.Count;)
        {
            if (regions.Count >= ImageBounds.MaxRegions)
                throw new ArgumentException($"Image exceeds the .NET packer's {ImageBounds.MaxRegions:N0}-region limit.");
            var next = first + 1;
            var end = segments[first].Address + (ulong)segments[first].Data.Length;
            while (next < segments.Count && segments[next].Address == end)
                end += (ulong)segments[next++].Data.Length;
            if (next == first + 1)
            {
                regions.Add(segments[first]);
                first = next;
                continue;
            }
            var content = new byte[(int)(end - segments[first].Address)];
            var offset = 0;
            for (var i = first; i < next; i++)
            {
                segments[i].Data.CopyTo(content, offset);
                offset += segments[i].Data.Length;
            }
            regions.Add(new ImageSegment(segments[first].Address, content));
            first = next;
        }
        return regions;
    }
}

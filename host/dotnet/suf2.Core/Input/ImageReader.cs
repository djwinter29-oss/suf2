namespace Suf2.Input;

internal static class ImageReader
{
    internal static List<Segment> Read(string input, uint baseAddress, ulong? end, byte? fill)
    {
        List<Segment> segments = Path.GetExtension(input).ToLowerInvariant() switch
        {
            ".bin" => BinaryImageReader.Read(input, baseAddress),
            ".hex" => IntelHexImageReader.Read(input),
            ".elf" => ElfImageReader.Read(input),
            ".uf2" => Uf2ImageReader.Read(input),
            _ => throw new ArgumentException("Input extension must be .bin, .hex, .elf or .uf2.")
        };
        var regions = Normalize(segments);
        if (regions[0].Address != baseAddress)
            throw new ArgumentException("--base must equal the lowest loaded physical address.");
        if (!end.HasValue && !fill.HasValue)
            return regions;
        if (end is not { } endAddress || fill is not { } fillByte)
            throw new ArgumentException("Gap filling requires both --end and --fill.");
        if (endAddress < regions[^1].Address + (ulong)regions[^1].Data.Length || endAddress > ImageLimits.AddressLimit)
            throw new ArgumentException("Selected range would discard loaded bytes.");
        var length = endAddress - baseAddress;
        if (length is 0 or > ImageLimits.MaxImageSize)
            throw new ArgumentException("Image must contain 1 byte to 16 MiB.");
        var image = new byte[(int)length];
        Array.Fill(image, fillByte);
        foreach (var segment in regions)
            segment.Data.CopyTo(image, (int)(segment.Address - baseAddress));
        return [new Segment(baseAddress, image)];
    }

    internal static List<Segment> Normalize(List<Segment> segments)
    {
        if (segments.Count == 0)
            throw new ArgumentException("Input has no loaded bytes.");
        segments.Sort((a, b) => a.Address.CompareTo(b.Address));
        ulong previousEnd = 0;
        ulong total = 0;
        foreach (var segment in segments)
        {
            if (segment.Data.Length == 0 || segment.Address >= ImageLimits.AddressLimit ||
                (ulong)segment.Data.Length > ImageLimits.AddressLimit - segment.Address)
                throw new ArgumentException("Loaded region is empty or overflows 32 bits.");
            if (segment.Address < previousEnd)
                throw new ArgumentException("Overlapping loaded segments are not permitted.");
            previousEnd = segment.Address + (ulong)segment.Data.Length;
            total += (ulong)segment.Data.Length;
            if (total > ImageLimits.MaxImageSize)
                throw new ArgumentException("Loaded image exceeds 16 MiB.");
        }
        var regions = new List<Segment>();
        for (var first = 0; first < segments.Count;)
        {
            if (regions.Count >= ImageLimits.MaxRegions)
                throw new ArgumentException($"Image exceeds the .NET packer's {ImageLimits.MaxRegions:N0}-region limit.");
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
            regions.Add(new Segment(segments[first].Address, content));
            first = next;
        }
        return regions;
    }
}

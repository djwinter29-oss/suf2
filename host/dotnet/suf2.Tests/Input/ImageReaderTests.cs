using Suf2.Input;
using Xunit;

namespace Suf2.Tests.Input;

public sealed class ImageReaderTests
{
    [Fact]
    public void Regions_merge_adjacent_bytes_without_allocating_or_filling_the_address_span()
    {
        var regions = ImageReader.Normalize(
            [new Segment(uint.MaxValue, [3]), new Segment(1, [2]), new Segment(0, [1])]);
        Assert.Equal(2, regions.Count);
        Assert.Equal(0UL, regions[0].Address);
        Assert.Equal(new byte[] { 1, 2 }, regions[0].Data);
        Assert.Equal((ulong)uint.MaxValue, regions[1].Address);
        Assert.Equal(new byte[] { 3 }, regions[1].Data);
        Assert.Throws<ArgumentException>(() => ImageReader.Normalize(
            [new Segment(0, [1, 2]), new Segment(1, [2])]));
        Assert.Throws<ArgumentException>(() => ImageReader.Normalize([new Segment(uint.MaxValue, [1, 2])]));
        Assert.Throws<ArgumentException>(() => ImageReader.Normalize(
            [new Segment(0, new byte[16 * 1024 * 1024 + 1])]));
    }

    [Fact]
    public void Normalized_images_reject_more_than_the_region_limit()
    {
        var segments = Enumerable.Range(0, ImageLimits.MaxRegions + 1)
            .Select(index => new Segment((ulong)(index * 2), [1]))
            .ToList();

        Assert.Equal(ImageLimits.MaxRegions,
            ImageReader.Normalize(segments.Take(ImageLimits.MaxRegions).ToList()).Count);
        var error = Assert.Throws<ArgumentException>(() => ImageReader.Normalize(segments));
        Assert.Contains("1,024", error.Message);
    }
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Suf2.Input.Regions;
using Xunit;

namespace Suf2.Core.Tests.Input.Regions;

public sealed class ImageRegionNormalizerTests
{
    [Fact]
    public void Regions_merge_adjacent_bytes_without_allocating_or_filling_the_address_span()
    {
        var regions = ImageRegionNormalizer.Normalize(
            [new ImageSegment(uint.MaxValue, [3]), new ImageSegment(1, [2]), new ImageSegment(0, [1])]);
        Assert.Equal(2, regions.Count);
        Assert.Equal(0UL, regions[0].Address);
        Assert.Equal(new byte[] { 1, 2 }, regions[0].Data);
        Assert.Equal((ulong)uint.MaxValue, regions[1].Address);
        Assert.Equal(new byte[] { 3 }, regions[1].Data);
        Assert.Throws<ArgumentException>(() => ImageRegionNormalizer.Normalize(
            [new ImageSegment(0, [1, 2]), new ImageSegment(1, [2])]));
        Assert.Throws<ArgumentException>(() => ImageRegionNormalizer.Normalize([new ImageSegment(uint.MaxValue, [1, 2])]));
        Assert.Throws<ArgumentException>(() => ImageRegionNormalizer.Normalize(
            [new ImageSegment(0, new byte[16 * 1024 * 1024 + 1])]));
    }

    [Fact]
    public void Normalized_images_reject_more_than_the_region_limit()
    {
        var segments = Enumerable.Range(0, ImageBounds.MaxRegions + 1)
            .Select(index => new ImageSegment((ulong)(index * 2), [1]))
            .ToList();

        Assert.Equal(ImageBounds.MaxRegions,
            ImageRegionNormalizer.Normalize(segments.Take(ImageBounds.MaxRegions).ToList()).Count);
        var error = Assert.Throws<ArgumentException>(() => ImageRegionNormalizer.Normalize(segments));
        Assert.Contains("1,024", error.Message);
    }
}

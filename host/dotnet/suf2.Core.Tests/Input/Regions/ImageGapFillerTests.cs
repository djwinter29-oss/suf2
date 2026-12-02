// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Suf2.Input.Regions;
using Xunit;

namespace Suf2.Core.Tests.Input.Regions;

public sealed class ImageGapFillerTests
{
    private static List<ImageSegment> Regions() => [new(0x10, [1]), new(0x14, [2])];

    [Fact]
    public void Fill_places_regions_in_the_explicit_range()
    {
        var image = Assert.Single(ImageGapFiller.Fill(Regions(), 0x10, 0x16, 0xff));
        Assert.Equal(0x10UL, image.Address);
        Assert.Equal(new byte[] { 1, 0xff, 0xff, 0xff, 2, 0xff }, image.Data);
    }

    [Fact]
    public void Fill_rejects_partial_options_and_ranges_that_drop_bytes()
    {
        Assert.Throws<ArgumentException>(() => ImageGapFiller.Fill(Regions(), 0x10, 0x16, null));
        Assert.Throws<ArgumentException>(() => ImageGapFiller.Fill(Regions(), 0x10, 0x14, 0));
    }

    [Fact]
    public void Fill_without_options_returns_the_regions_unchanged()
    {
        var regions = Regions();
        Assert.Same(regions, ImageGapFiller.Fill(regions, 0x10, null, null));
    }
}

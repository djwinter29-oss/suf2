// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Xunit;

namespace Suf2.Api.Tests.Api;

public sealed class FirmwareRegionTests
{
    [Fact]
    public void Constructor_copies_the_input_bytes()
    {
        var source = new byte[] { 1, 2, 3 };
        var region = new FirmwareRegion(0x1000, source);
        source[0] = 9;

        Assert.Equal(1, region.Data.Span[0]);
    }

    [Fact]
    public void Constructor_rejects_empty_data()
    {
        Assert.Throws<ArgumentException>(() => new FirmwareRegion(0, Array.Empty<byte>()));
    }

    [Fact]
    public void Constructor_rejects_data_that_exceeds_the_address_space()
    {
        Assert.Throws<ArgumentException>(() =>
            new FirmwareRegion(uint.MaxValue, new byte[] { 1, 2 }));
    }
}

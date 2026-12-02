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
}

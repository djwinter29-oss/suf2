// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Buffers.Binary;
using Suf2.Input.Formats;
using Suf2.Input.Regions;
using Xunit;

namespace Suf2.Core.Tests.Input.Formats;

public sealed class Uf2ImageReaderTests
{
    private static byte[] Block(uint address, byte[] payload, uint number, uint total,
        uint flags = 0x2000, uint family = 0xE48BFF56)
    {
        var block = new byte[512];
        uint[] header = [0x0A324655, 0x9E5D5157, flags, address, (uint)payload.Length, number, total, family];
        for (var i = 0; i < header.Length; i++)
            BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(i * 4), header[i]);
        payload.CopyTo(block, 32);
        BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(508), 0x0AB16F30);
        return block;
    }

    private static byte[] File(params byte[][] blocks) => blocks.SelectMany(block => block).ToArray();

    [Fact]
    public void Reads_addressed_blocks_regardless_of_file_order()
    {
        var segments = Uf2ImageReader.Parse(File(
            Block(0x1004, [99, 100, 101, 102], 1, 2), Block(0x1000, [97, 98, 99, 100], 0, 2)));
        var parsed = Assert.Single(segments);
        Assert.Equal(0x1000UL, parsed.Address);
        Assert.Equal(8, parsed.Data.Length);
        var regions = ImageRegionNormalizer.Normalize(segments);
        var region = Assert.Single(regions);
        Assert.Equal(0x1000UL, region.Address);
        Assert.Equal(8, region.Data.Length);
    }

    [Fact]
    public void Family_flag_is_optional_but_metadata_must_be_consistent()
    {
        Assert.Single(Uf2ImageReader.Parse(File(Block(0, [1, 2, 3, 4], 0, 1, flags: 0, family: 4))));
        var error = Assert.Throws<ArgumentException>(() => Uf2ImageReader.Parse(File(
            Block(0, [1, 2, 3, 4], 0, 2), Block(4, [1, 2, 3, 4], 1, 2, family: 1))));
        Assert.Contains("inconsistent flags", error.Message);
    }

    [Fact]
    public void Rejects_malformed_blocks()
    {
        byte[] four = [1, 2, 3, 4];
        var good = File(Block(0, four, 0, 2), Block(4, four, 1, 2));
        var padding = (byte[])good.Clone();
        padding[40] = 1;
        var badMagic = (byte[])good.Clone();
        badMagic[0] = 0;
        var cases = new Dictionary<string, byte[]>
        {
            ["complete 512"] = good[..^1],
            ["invalid magic"] = badMagic,
            ["unsupported flags"] = File(Block(0, four, 0, 1, flags: 0x1)),
            ["block count"] = File(Block(0, four, 0, 2)),
            ["duplicate block"] = File(Block(0, four, 0, 2), Block(4, four, 0, 2)),
            ["4 to 476"] = File(Block(0, [1, 2, 3], 0, 1)),
            ["aligned"] = File(Block(2, four, 0, 1)),
            ["overflow"] = File(Block(0xFFFFFFFC, [1, 2, 3, 4, 5, 6, 7, 8], 0, 1)),
            ["padding"] = padding,
            ["not firmware input"] = File(Block(0, four, 0, 1, family: 0x1E0424ED)),
        };
        foreach (var (message, data) in cases)
        {
            var error = Assert.Throws<ArgumentException>(() => Uf2ImageReader.Parse(data));
            Assert.Contains(message, error.Message);
        }
    }

    [Fact]
    public void Overlapping_blocks_are_rejected_by_normalization()
    {
        var segments = Uf2ImageReader.Parse(File(
            Block(0, [1, 2, 3, 4, 5, 6, 7, 8], 0, 2), Block(4, [1, 2, 3, 4], 1, 2)));
        Assert.Throws<ArgumentException>(() => ImageRegionNormalizer.Normalize(segments));
    }
}

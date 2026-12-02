// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Buffers.Binary;
using Suf2.Input.Formats;
using Suf2.Input.Regions;
using Xunit;
using Xunit.Abstractions;

namespace Suf2.Core.Tests.Input.Formats;

public sealed class Uf2ImageReaderTests(ITestOutputHelper output)
{
    [Theory]
    [InlineData(0)]
    [InlineData(8 * 1024 * 1024 + 1)]
    public void Invalid_container_lengths_are_rejected_without_reading_the_file(int length)
    {
        var path = Path.GetTempFileName();
        try
        {
            using (var file = new FileStream(path, FileMode.Open, FileAccess.Write))
                file.SetLength(length);
            Assert.Throws<ArgumentException>(() => Uf2ImageReader.Read(path));

            var before = GC.GetAllocatedBytesForCurrentThread();
            var error = Assert.Throws<ArgumentException>(() => Uf2ImageReader.Read(path));
            var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            Assert.Contains("complete 512", error.Message);
            Assert.True(allocated < 64 * 1024, $"Invalid container allocated {allocated:N0} bytes.");
        }
        finally
        {
            System.IO.File.Delete(path);
        }
    }

    [Fact]
    public void Excess_loaded_bytes_are_rejected_before_copying_image_data()
    {
        var data = Blocks(40_000, index => ((uint)(index * 476), 476));
        Uf2ImageReader.Parse(File(Block(0, [0, 0, 0, 0], 0, 1)));

        var before = GC.GetAllocatedBytesForCurrentThread();
        var error = Assert.Throws<ArgumentException>(() => Uf2ImageReader.Parse(data));
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        output.WriteLine($"Rejected 19,040,000 image bytes: {allocated:N0} allocated bytes.");
        Assert.Contains("Loaded image exceeds 16 MiB", error.Message);
        Assert.True(allocated < 2 * 1024 * 1024, $"Rejected image allocated {allocated:N0} bytes.");
    }

    [Fact]
    public void The_loaded_byte_limit_is_inclusive()
    {
        const int length = ImageBounds.MaxLoadedImageBytes;
        var data = Blocks((length + 475) / 476,
            index => ((uint)(index * 476), Math.Min(476, length - index * 476)));

        var segment = Assert.Single(Uf2ImageReader.Parse(data));

        Assert.Equal(0UL, segment.Address);
        Assert.Equal(length, segment.Data.Length);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Invalid_ranges_are_rejected_before_copying_a_large_valid_prefix(bool overlap)
    {
        const int prefixCount = 4096;
        const int prefixLength = prefixCount * 476;
        var count = prefixCount + (overlap ? 1 : ImageBounds.MaxRegions);
        var data = Blocks(count, index => index < prefixCount
            ? ((uint)(index * 476), 476)
            : ((uint)(overlap ? prefixLength - 4 : prefixLength + 4 + (index - prefixCount) * 8), 4));
        Uf2ImageReader.Parse(File(Block(0, [0, 0, 0, 0], 0, 1)));

        var before = GC.GetAllocatedBytesForCurrentThread();
        var error = Assert.Throws<ArgumentException>(() => Uf2ImageReader.Parse(data));
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        Assert.Contains(overlap ? "Overlapping" : "region limit", error.Message);
        Assert.True(allocated < 512 * 1024, $"Rejected ranges allocated {allocated:N0} bytes.");
    }

    [Fact]
    public void Sorting_large_reversed_input_does_not_duplicate_block_storage()
    {
        const int count = 4096;
        var data = new byte[count * 512];
        for (var index = 0; index < count; index++)
        {
            var number = (uint)(count - index - 1);
            var payload = new byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(payload, number);
            Block(number * 4, payload, number, count).CopyTo(data, index * 512);
        }
        Uf2ImageReader.Parse(File(Block(0, [0, 0, 0, 0], 0, 1)));

        var before = GC.GetAllocatedBytesForCurrentThread();
        var segments = Uf2ImageReader.Parse(data);
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        output.WriteLine($"4,096 reversed UF2 blocks: {allocated:N0} allocated bytes.");
        Assert.True(allocated < 256 * 1024, $"UF2 conversion allocated {allocated:N0} bytes.");
        var segment = Assert.Single(segments);
        Assert.Equal(0UL, segment.Address);
        Assert.Equal(count * 4, segment.Data.Length);
        for (var index = 0; index < count; index++)
            Assert.Equal((uint)index, BinaryPrimitives.ReadUInt32LittleEndian(segment.Data.AsSpan(index * 4)));
    }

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

    private static byte[] Blocks(int count, Func<int, (uint Address, int Size)> describe)
    {
        var data = new byte[count * 512];
        var block = Block(0, new byte[476], 0, (uint)count);
        for (var index = 0; index < count; index++)
        {
            var (address, size) = describe(index);
            BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(12), address);
            BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(16), (uint)size);
            BinaryPrimitives.WriteUInt32LittleEndian(block.AsSpan(20), (uint)index);
            block.CopyTo(data, index * 512);
        }
        return data;
    }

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
    public void Overlapping_blocks_are_rejected_by_the_reader()
    {
        Assert.Throws<ArgumentException>(() => Uf2ImageReader.Parse(File(
            Block(0, [1, 2, 3, 4, 5, 6, 7, 8], 0, 2), Block(4, [1, 2, 3, 4], 1, 2))));
    }
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Buffers.Binary;
using Suf2.Input.Formats;
using Suf2.Input.Regions;
using Xunit;

namespace Suf2.Core.Tests.Input.Formats;

public sealed class IntelHexImageReaderTests
{
    private static string HexRecord(byte type, ushort address, params byte[] data)
    {
        var record = new byte[data.Length + 5];
        record[0] = checked((byte)data.Length);
        BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(1, 2), address);
        record[3] = type;
        data.CopyTo(record, 4);
        record[^1] = unchecked((byte)-record.Take(record.Length - 1).Sum(value => value));
        return $":{Convert.ToHexString(record)}\n";
    }

    [Fact]
    public void Coalesces_adjacent_records_before_applying_the_range_limit()
    {
        var path = Path.GetTempFileName();
        try
        {
            using (var writer = new StreamWriter(path))
            {
                for (var index = 0; index <= ImageBounds.MaxHexSegments; index++)
                    writer.Write(HexRecord(0, (ushort)index, (byte)index));
                writer.Write(HexRecord(1, 0));
            }

            var segments = IntelHexImageReader.Read(path);
            var segment = Assert.Single(segments);
            Assert.Equal(ImageBounds.MaxHexSegments + 1, segment.Data.Length);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Rejects_too_many_separate_data_ranges()
    {
        var path = Path.GetTempFileName();
        try
        {
            using (var writer = new StreamWriter(path))
            {
                for (var index = 0; index <= ImageBounds.MaxHexSegments; index++)
                    writer.Write(HexRecord(0, (ushort)(index * 2), 1));
                writer.Write(HexRecord(1, 0));
            }

            var error = Assert.Throws<ArgumentException>(() => IntelHexImageReader.Read(path));
            Assert.Contains("1,024", error.Message);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Merges_out_of_order_adjacent_records_beyond_the_pre_merge_limit()
    {
        const int records = ImageBounds.MaxHexSegments + 100;
        var path = Path.GetTempFileName();
        try
        {
            using (var writer = new StreamWriter(path))
            {
                for (var index = records - 1; index >= 0; index--)
                    writer.Write(HexRecord(0, (ushort)index, (byte)index));
                writer.Write(HexRecord(1, 0));
            }

            var segment = Assert.Single(IntelHexImageReader.Read(path));
            Assert.Equal(0UL, segment.Address);
            Assert.Equal(records, segment.Data.Length);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Merges_multiple_sorted_batches_without_losing_adjacent_ranges()
    {
        var path = Path.GetTempFileName();
        try
        {
            using (var writer = new StreamWriter(path))
            {
                for (var address = 8_191; address >= 0; address--)
                    writer.Write(HexRecord(0, (ushort)address, (byte)address));
                for (var address = 24_575; address >= 16_384; address--)
                    writer.Write(HexRecord(0, (ushort)address, (byte)address));
                for (var address = 16_383; address >= 8_192; address--)
                    writer.Write(HexRecord(0, (ushort)address, (byte)address));
                for (var address = 32_767; address >= 24_576; address--)
                    writer.Write(HexRecord(0, (ushort)address, (byte)address));
                writer.Write(HexRecord(1, 0));
            }

            var segment = Assert.Single(IntelHexImageReader.Read(path));
            Assert.Equal(0UL, segment.Address);
            Assert.Equal(32_768, segment.Data.Length);
            Assert.Equal(Enumerable.Range(0, 32_768).Select(value => (byte)value), segment.Data);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Accepts_a_source_container_larger_than_the_loaded_image_limit()
    {
        var path = Path.GetTempFileName();
        try
        {
            using (var writer = new StreamWriter(path))
            {
                writer.Write(HexRecord(1, 0));
                var padding = new string(' ', 1_000) + "\n";
                var written = new FileInfo(path).Length;
                while (written <= ImageBounds.MaxLoadedImageBytes)
                {
                    writer.Write(padding);
                    written += padding.Length;
                }
            }

            Assert.Empty(IntelHexImageReader.Read(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Rejects_a_source_container_larger_than_64_MiB()
    {
        var path = Path.GetTempFileName();
        try
        {
            using (var file = new FileStream(path, FileMode.Create, FileAccess.Write))
                file.SetLength(ImageBounds.MaxIntelHexInputBytes + 1L);

            var error = Assert.Throws<ArgumentException>(() => IntelHexImageReader.Read(path));
            Assert.Contains("64 MiB", error.Message);
        }
        finally
        {
            File.Delete(path);
        }
    }
}

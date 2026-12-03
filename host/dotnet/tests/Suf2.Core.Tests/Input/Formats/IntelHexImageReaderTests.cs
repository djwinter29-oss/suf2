// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Buffers.Binary;
using Suf2.Input.Formats;
using Suf2.Input.Regions;
using Xunit;
using Xunit.Abstractions;

namespace Suf2.Core.Tests.Input.Formats;

public sealed class IntelHexImageReaderTests(ITestOutputHelper output)
{
    [Theory]
    [InlineData(16)]
    [InlineData(128)]
    public void Large_import_reuses_line_and_record_storage(int payloadLength)
    {
        const int length = 1024 * 1024;
        var directory = Directory.CreateTempSubdirectory();
        var path = Path.Combine(directory.FullName, "image.hex");
        try
        {
            var payload = Enumerable.Range(0, payloadLength).Select(value => (byte)value).ToArray();
            using (var writer = new StreamWriter(path))
            {
                for (var address = 0; address < length; address += payloadLength)
                {
                    if ((address & 0xffff) == 0)
                        writer.Write(HexRecord(4, 0, (byte)(address >> 24), (byte)(address >> 16)));
                    writer.Write(HexRecord(0, (ushort)address, payload));
                }
                writer.Write(HexRecord(1, 0));
            }
            FirmwareImageReader.Load(path);

            var before = GC.GetAllocatedBytesForCurrentThread();
            var regions = FirmwareImageReader.Load(path);
            var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            var region = Assert.Single(regions);
            Assert.Equal(0U, region.Address);
            Assert.Equal(length, region.Data.Length);
            for (var offset = 0; offset < length; offset += payloadLength)
                Assert.True(region.Data.Span.Slice(offset, payloadLength).SequenceEqual(payload));
            output.WriteLine($"1 MiB HEX, {payloadLength}-byte records: {allocated:N0} allocated bytes.");
            Assert.True(allocated < 4 * length, $"HEX import allocated {allocated:N0} bytes.");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData("\n")]
    [InlineData("\r")]
    [InlineData("\r\n")]
    public void Maximum_record_crosses_buffers_with_bounded_whitespace_and_unterminated_EOF(string newline)
    {
        var path = Path.GetTempFileName();
        try
        {
            var payload = Enumerable.Range(0, 255).Select(value => (byte)value).ToArray();
            var prefix = string.Concat(Enumerable.Repeat(new string(' ', 1023) + "\n", 3))
                + new string(' ', 1000) + "\n";
            var record = new string(' ', 251) + HexRecord(0, 0x1000, payload).TrimEnd('\n').ToLowerInvariant()
                + new string('\t', 252);
            File.WriteAllText(path, prefix + record + newline + HexRecord(1, 0).TrimEnd('\n'));

            var segment = Assert.Single(IntelHexImageReader.Read(path));

            Assert.Equal(0x1000UL, segment.Address);
            Assert.Equal(payload, segment.Data);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void CRLF_records_do_not_allocate_phantom_empty_lines()
    {
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            var text = string.Concat(Enumerable.Range(0, 10_000)
                .Select(index => HexRecord(0, (ushort)index, (byte)index))) + HexRecord(1, 0);
            var lfPath = Path.Combine(directory.FullName, "lf.hex");
            var crlfPath = Path.Combine(directory.FullName, "crlf.hex");
            File.WriteAllText(lfPath, text);
            File.WriteAllText(crlfPath, text.Replace("\n", "\r\n"));
            IntelHexImageReader.Read(lfPath);
            IntelHexImageReader.Read(crlfPath);

            var before = GC.GetAllocatedBytesForCurrentThread();
            var lf = IntelHexImageReader.Read(lfPath);
            var lfAllocated = GC.GetAllocatedBytesForCurrentThread() - before;
            before = GC.GetAllocatedBytesForCurrentThread();
            var crlf = IntelHexImageReader.Read(crlfPath);
            var crlfAllocated = GC.GetAllocatedBytesForCurrentThread() - before;

            Assert.Equal(Assert.Single(lf).Data, Assert.Single(crlf).Data);
            output.WriteLine($"10,000 HEX records: LF {lfAllocated:N0}; CRLF {crlfAllocated:N0} allocated bytes.");
            Assert.InRange(crlfAllocated - lfAllocated, -32_768L, 32_768L);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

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

    [Theory]
    [InlineData("\n")]
    [InlineData("\r")]
    [InlineData("\r\n")]
    public void Accepts_record_line_endings_without_changing_image_bytes(string newline)
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, (HexRecord(0, 0x1000, 7, 8) + HexRecord(1, 0))
                .Replace("\n", newline));

            var segment = Assert.Single(IntelHexImageReader.Read(path));
            Assert.Equal(0x1000UL, segment.Address);
            Assert.Equal(new byte[] { 7, 8 }, segment.Data);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Rejects_non_hex_characters_in_record_data()
    {
        var path = Path.GetTempFileName();
        try
        {
            var record = HexRecord(0, 0x1000, 7, 8)
                .Replace("0708", "G708", StringComparison.Ordinal);
            File.WriteAllText(path, record + HexRecord(1, 0));

            Assert.Throws<ArgumentException>(() => IntelHexImageReader.Read(path));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Handles_CRLF_split_across_the_line_reader_buffer()
    {
        var path = Path.GetTempFileName();
        try
        {
            var padding = string.Concat(Enumerable.Repeat(new string(' ', 1023) + "\n", 3))
                + new string(' ', 1023) + "\r\n";
            File.WriteAllText(path, padding + HexRecord(0, 0x1000, 7, 8) + HexRecord(1, 0));

            var segment = Assert.Single(IntelHexImageReader.Read(path));
            Assert.Equal(new byte[] { 7, 8 }, segment.Data);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Theory]
    [InlineData("\n")]
    [InlineData("\r")]
    [InlineData("\r\n")]
    public void Rejects_oversized_lines_with_every_supported_line_ending(string newline)
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, new string(' ', 2048) + newline + HexRecord(1, 0));

            var error = Assert.Throws<ArgumentException>(() => IntelHexImageReader.Read(path));
            Assert.Contains("line is too long", error.Message);
        }
        finally
        {
            File.Delete(path);
        }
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

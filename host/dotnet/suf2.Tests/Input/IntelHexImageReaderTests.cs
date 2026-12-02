using System.Buffers.Binary;
using Suf2.Input;
using Xunit;

namespace Suf2.Tests.Input;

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
                for (var index = 0; index <= ImageLimits.MaxHexSegments; index++)
                    writer.Write(HexRecord(0, (ushort)index, (byte)index));
                writer.Write(HexRecord(1, 0));
            }

            var segments = IntelHexImageReader.Read(path);
            var segment = Assert.Single(segments);
            Assert.Equal(ImageLimits.MaxHexSegments + 1, segment.Data.Length);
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
                for (var index = 0; index <= ImageLimits.MaxHexSegments; index++)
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
        const int records = ImageLimits.MaxHexSegments + 100;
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
}

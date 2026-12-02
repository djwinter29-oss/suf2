using System.Buffers.Binary;
using System.Text;

namespace Suf2.Input;

internal static class IntelHexImageReader
{
    internal static List<Segment> Read(string path)
    {
        var segments = new List<SegmentBuilder>();
        ulong upper = 0;
        var segmented = false;
        var eof = false;
        var loaded = 0;
        var startSegmentSeen = false;
        var startLinearSeen = false;
        using var file = File.OpenRead(path);
        if (file.Length > ImageLimits.MaxImageSize)
            throw new ArgumentException("Input file exceeds 16 MiB.");
        using var reader = new StreamReader(file, Encoding.ASCII, false);
        // A HEX record has at most 521 characters. Bound each line before decoding.
        while (ReadHexLine(reader) is { } line)
        {
            line = line.Trim();
            if (line.Length == 0)
                continue;
            if (eof)
                throw new ArgumentException("Intel HEX contains records after EOF.");
            if (line[0] != ':' || line.Length < 11 || line.Length % 2 != 1 ||
                !IsHex(line.AsSpan(1)))
                throw new ArgumentException("Invalid Intel HEX record.");
            var record = Convert.FromHexString(line.AsSpan(1));
            if (record.Length != record[0] + 5 || record.Sum(b => (int)b) % 256 != 0)
                throw new ArgumentException("Intel HEX length or checksum is invalid.");
            var count = record[0];
            var address = BinaryPrimitives.ReadUInt16BigEndian(record.AsSpan(1, 2));
            var type = record[3];
            var data = record.AsSpan(4, count);
            if (type != 0 && address != 0)
                throw new ArgumentException("Intel HEX control record address must be zero.");
            switch (type)
            {
                case 0:
                    var physical = upper + address;
                    var leading = segmented ? Math.Min(count, 0x10000 - address) : count;
                    if (physical + (ulong)leading > ImageLimits.AddressLimit)
                        throw new ArgumentException("Intel HEX data overflows 32 bits.");
                    loaded = checked(loaded + count);
                    if (loaded > ImageLimits.MaxImageSize)
                        throw new ArgumentException("Loaded image exceeds 16 MiB.");
                    if (leading != 0)
                        AppendHexSegment(segments, physical, data[..leading]);
                    if (leading < count)
                        AppendHexSegment(segments, upper, data[leading..]);
                    break;
                case 1 when count == 0:
                    eof = true;
                    break;
                case 2 when count == 2:
                    upper = (ulong)BinaryPrimitives.ReadUInt16BigEndian(data) << 4;
                    segmented = true;
                    break;
                case 4 when count == 2:
                    upper = (ulong)BinaryPrimitives.ReadUInt16BigEndian(data) << 16;
                    segmented = false;
                    break;
                // Start-address records are entry points, not image mapping bases.
                case 3 when count == 4:
                    if (startSegmentSeen)
                        throw new ArgumentException("Duplicate Intel HEX type 3 entry-point record.");
                    startSegmentSeen = true;
                    break;
                case 5 when count == 4:
                    if (startLinearSeen)
                        throw new ArgumentException("Duplicate Intel HEX type 5 entry-point record.");
                    startLinearSeen = true;
                    break;
                default:
                    throw new ArgumentException("Unsupported Intel HEX type or invalid record length.");
            }
        }
        if (!eof)
            throw new ArgumentException("Intel HEX EOF record is required.");
        Compact(segments);
        return segments.Select(segment => segment.Build()).ToList();
    }

    private static void AppendHexSegment(
        List<SegmentBuilder> segments, ulong address, ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
            return;
        if (segments.Count != 0 && address == segments[^1].End)
        {
            segments[^1].Append(data);
            return;
        }
        if (segments.Count >= ImageLimits.MaxHexSegments)
        {
            // Out-of-order but adjacent records merge once sorted; only a fragmented
            // result beyond the region limit is rejected.
            Compact(segments);
            if (segments.Count > ImageLimits.MaxRegions)
                throw new ArgumentException(
                    $"Intel HEX exceeds the .NET limit of {ImageLimits.MaxRegions:N0} separate data ranges.");
        }
        segments.Add(new SegmentBuilder(address, data));
    }

    private static void Compact(List<SegmentBuilder> segments)
    {
        segments.Sort((a, b) => a.Address.CompareTo(b.Address));
        var merged = new List<SegmentBuilder>();
        foreach (var segment in segments)
        {
            if (merged.Count != 0 && merged[^1].End == segment.Address)
                merged[^1].Append(segment.Data);
            else
                merged.Add(segment);
        }
        segments.Clear();
        segments.AddRange(merged);
    }

    private sealed class SegmentBuilder
    {
        private readonly List<byte> _data = [];

        internal SegmentBuilder(ulong address, ReadOnlySpan<byte> data)
        {
            Address = address;
            Append(data);
        }

        internal ulong Address { get; }
        internal ulong End => Address + (ulong)_data.Count;
        internal ReadOnlySpan<byte> Data => System.Runtime.InteropServices.CollectionsMarshal.AsSpan(_data);

        internal void Append(ReadOnlySpan<byte> data)
        {
            foreach (var value in data)
                _data.Add(value);
        }

        internal Segment Build() => new(Address, _data.ToArray());
    }

    private static string? ReadHexLine(StreamReader reader)
    {
        var line = new StringBuilder();
        int value;
        while ((value = reader.Read()) != -1 && value != '\n')
        {
            if (line.Length >= 1024)
                throw new ArgumentException("Intel HEX line is too long.");
            line.Append((char)value);
        }
        return value == -1 && line.Length == 0 ? null : line.ToString();
    }

    private static bool IsHex(ReadOnlySpan<char> value)
    {
        foreach (var character in value)
            if (character is not (>= '0' and <= '9' or >= 'A' and <= 'F' or >= 'a' and <= 'f'))
                return false;
        return true;
    }
}

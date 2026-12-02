// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Buffers;
using System.Buffers.Binary;
using System.Text;
using Suf2.Input.Regions;

namespace Suf2.Input.Formats;

internal static class IntelHexImageReader
{
    private static readonly IComparer<IntelHexSegmentBuilder> SegmentAddressComparer =
        Comparer<IntelHexSegmentBuilder>.Create((left, right) => left.Address.CompareTo(right.Address));

    internal static List<ImageSegment> Read(string path)
    {
        var segments = new List<IntelHexSegmentBuilder>();
        var sortedCount = 0;
        ulong upper = 0;
        var segmented = false;
        var eof = false;
        var loaded = 0;
        var startSegmentSeen = false;
        var startLinearSeen = false;
        using var file = File.OpenRead(path);
        if (file.Length > ImageBounds.MaxIntelHexInputBytes)
            throw new ArgumentException("Intel HEX input file exceeds 64 MiB.");
        using var reader = new StreamReader(file, Encoding.ASCII, false);
        // A HEX record has at most 521 characters. Bound each line before decoding.
        var lines = new BoundedHexLineReader(reader);
        Span<byte> recordBuffer = stackalloc byte[byte.MaxValue + 5];
        while (lines.TryReadLine(out var line))
        {
            line = line.Trim();
            if (line.Length == 0)
                continue;
            if (eof)
                throw new ArgumentException("Intel HEX contains records after EOF.");
            if (line[0] != ':' || line.Length < 11 || line.Length % 2 != 1 ||
                !IsHex(line[1..]))
                throw new ArgumentException("Invalid Intel HEX record.");
            if ((line.Length - 1) / 2 > recordBuffer.Length)
                throw new ArgumentException("Intel HEX length or checksum is invalid.");
            if (Convert.FromHexString(line[1..], recordBuffer, out var consumed, out var written)
                != OperationStatus.Done || consumed != line.Length - 1)
                throw new ArgumentException("Invalid Intel HEX record.");
            var record = recordBuffer[..written];
            var checksum = 0;
            foreach (var value in record)
                checksum += value;
            if (record.Length != record[0] + 5 || checksum % 256 != 0)
                throw new ArgumentException("Intel HEX length or checksum is invalid.");
            var count = record[0];
            var address = BinaryPrimitives.ReadUInt16BigEndian(record.Slice(1, 2));
            var type = record[3];
            var data = record.Slice(4, count);
            if (type != 0 && address != 0)
                throw new ArgumentException("Intel HEX control record address must be zero.");
            switch (type)
            {
                case 0:
                    var physical = upper + address;
                    var leading = segmented ? Math.Min(count, 0x10000 - address) : count;
                    if (physical + (ulong)leading > ImageBounds.AddressLimit)
                        throw new ArgumentException("Intel HEX data overflows 32 bits.");
                    loaded = checked(loaded + count);
                    if (loaded > ImageBounds.MaxLoadedImageBytes)
                        throw new ArgumentException("Loaded image exceeds 16 MiB.");
                    if (leading != 0)
                        AppendHexSegment(segments, ref sortedCount, physical, data[..leading]);
                    if (leading < count)
                        AppendHexSegment(segments, ref sortedCount, upper, data[leading..]);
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
        Compact(segments, ref sortedCount);
        return segments.Select(segment => segment.Build()).ToList();
    }

    private static void AppendHexSegment(
        List<IntelHexSegmentBuilder> segments, ref int sortedCount, ulong address, ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
            return;
        if (segments.Count != 0 && address == segments[^1].End)
        {
            segments[^1].Append(data);
            return;
        }
        if (segments.Count >= ImageBounds.MaxHexSegments)
        {
            Compact(segments, ref sortedCount);
            if (segments.Count > ImageBounds.MaxRegions)
                throw new ArgumentException(
                    $"Intel HEX exceeds the .NET limit of {ImageBounds.MaxRegions:N0} separate data ranges.");
        }
        segments.Add(new IntelHexSegmentBuilder(address, data));
    }

    private static void Compact(List<IntelHexSegmentBuilder> segments, ref int sortedCount)
    {
        var count = segments.Count;
        if (sortedCount == count)
            return;
        segments.Sort(sortedCount, count - sortedCount, SegmentAddressComparer);
        var merged = new List<IntelHexSegmentBuilder>(count);
        var prefix = 0;
        var batch = sortedCount;
        while (prefix < sortedCount || batch < count)
        {
            IntelHexSegmentBuilder segment;
            if (batch == count || prefix < sortedCount &&
                segments[prefix].Address <= segments[batch].Address)
                segment = segments[prefix++];
            else
                segment = segments[batch++];
            if (merged.Count != 0 && merged[^1].End == segment.Address)
                merged[^1].Append(segment.Data);
            else
                merged.Add(segment);
        }
        segments.Clear();
        segments.AddRange(merged);
        sortedCount = segments.Count;
    }

    private sealed class BoundedHexLineReader(StreamReader reader)
    {
        private const int MaxLineLength = 1024;
        private readonly char[] _buffer = new char[4096];
        private readonly char[] _line = new char[MaxLineLength];
        private int _offset;
        private int _count;
        private bool _skipLineFeed;

        internal bool TryReadLine(out ReadOnlySpan<char> line)
        {
            var lineLength = 0;
            while (true)
            {
                if (_offset == _count)
                {
                    _count = reader.Read(_buffer, 0, _buffer.Length);
                    _offset = 0;
                    if (_count == 0)
                    {
                        line = _line.AsSpan(0, lineLength);
                        return lineLength != 0;
                    }
                }

                if (_skipLineFeed)
                {
                    _skipLineFeed = false;
                    if (_buffer[_offset] == '\n')
                    {
                        _offset++;
                        continue;
                    }
                }

                var start = _offset;
                while (_offset < _count && _buffer[_offset] is not ('\r' or '\n'))
                    _offset++;
                var length = _offset - start;
                if (lineLength + length > MaxLineLength)
                    throw new ArgumentException("Intel HEX line is too long.");
                _buffer.AsSpan(start, length).CopyTo(_line.AsSpan(lineLength));
                lineLength += length;
                if (_offset < _count)
                {
                    _skipLineFeed = _buffer[_offset++] == '\r';
                    line = _line.AsSpan(0, lineLength);
                    return true;
                }
            }
        }
    }

    private static bool IsHex(ReadOnlySpan<char> value)
    {
        foreach (var character in value)
            if (character is not (>= '0' and <= '9' or >= 'A' and <= 'F' or >= 'a' and <= 'f'))
                return false;
        return true;
    }
}

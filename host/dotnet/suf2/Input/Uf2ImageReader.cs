using System.Buffers.Binary;

namespace Suf2.Input;

internal static class Uf2ImageReader
{
    private const int BlockSize = 512;
    private const uint Suf2Family = 0x1E0424ED;

    internal static List<Segment> Read(string path)
    {
        using var file = File.OpenRead(path);
        if (file.Length > 2L * ImageLimits.MaxImageSize)
            throw new ArgumentException("UF2 input exceeds the 32 MiB limit.");
        var data = new byte[(int)file.Length];
        file.ReadExactly(data);
        if (file.ReadByte() != -1)
            throw new ArgumentException("UF2 changed while reading.");
        return Parse(data);
    }

    private static uint U32(ReadOnlySpan<byte> block, int offset) =>
        BinaryPrimitives.ReadUInt32LittleEndian(block[offset..]);

    internal static List<Segment> Parse(byte[] data)
    {
        if (data.Length is 0 || data.Length % BlockSize != 0)
            throw new ArgumentException("UF2 input must contain complete 512-byte blocks.");
        var count = data.Length / BlockSize;
        var seen = new bool[count];
        var segments = new List<Segment>(count);
        uint firstFlags = 0, firstMetadata = 0;
        for (var index = 0; index < count; index++)
        {
            var block = data.AsSpan(index * BlockSize, BlockSize);
            var label = $"UF2 block {index}";
            if (U32(block, 0) != 0x0A324655 || U32(block, 4) != 0x9E5D5157 || U32(block, 508) != 0x0AB16F30)
                throw new ArgumentException($"{label}: invalid magic.");
            var flags = U32(block, 8);
            var metadata = U32(block, 28);
            if ((flags & 0x2000) != 0 && metadata == Suf2Family)
                throw new ArgumentException("SUF2 packages are not firmware input; select the original BIN, HEX, ELF or ordinary UF2.");
            if (flags is not (0 or 0x2000))
                throw new ArgumentException($"{label}: unsupported flags; only ordinary main-flash UF2 without metadata extensions is supported.");
            if (index == 0)
                (firstFlags, firstMetadata) = (flags, metadata);
            else if (flags != firstFlags || metadata != firstMetadata)
                throw new ArgumentException($"{label}: inconsistent flags or family/file-size metadata.");
            var number = U32(block, 20);
            if (U32(block, 24) != (uint)count || number >= (uint)count)
                throw new ArgumentException($"{label}: inconsistent block count or out-of-range block number.");
            if (seen[number])
                throw new ArgumentException($"{label}: duplicate block number.");
            seen[number] = true;
            var address = U32(block, 12);
            var size = U32(block, 16);
            if (size is 0 or > 476 || size % 4 != 0 || address % 4 != 0 ||
                (ulong)address + size > ImageLimits.AddressLimit)
                throw new ArgumentException($"{label}: payload must be 4 to 476 bytes, with 4-byte-aligned length/address and no address overflow.");
            if (block[(32 + (int)size)..508].IndexOfAnyExcept((byte)0) >= 0)
                throw new ArgumentException($"{label}: nonzero content padding.");
            segments.Add(new Segment(address, block.Slice(32, (int)size).ToArray()));
        }
        return segments;
    }
}

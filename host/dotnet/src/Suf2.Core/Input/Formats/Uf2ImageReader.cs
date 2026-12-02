// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Buffers.Binary;
using Suf2.Input.Regions;
using Suf2.WireFormat;

namespace Suf2.Input.Formats;

internal static class Uf2ImageReader
{
    private readonly record struct Block(
        uint Address, int Offset, int Size, uint Number, uint Total, (uint Flags, uint Metadata) Kind);

    internal static List<ImageSegment> Read(string path)
    {
        using var file = File.OpenRead(path);
        var length = file.Length;
        ValidateLength(length);
        var data = new byte[(int)length];
        file.ReadExactly(data);
        if (file.ReadByte() != -1)
            throw new ArgumentException("UF2 changed while reading.");
        return Parse(data);
    }

    private static uint U32(ReadOnlySpan<byte> block, int offset) =>
        BinaryPrimitives.ReadUInt32LittleEndian(block[offset..]);

    internal static List<ImageSegment> Parse(byte[] data)
    {
        ValidateLength(data.Length);
        var count = data.Length / Uf2Format.BlockSize;
        var seen = new bool[count];
        var blocks = new List<Block>(count);
        var loaded = 0;
        for (var index = 0; index < count; index++)
        {
            var block = ReadBlock(data, index);
            if (blocks.Count > 0 && block.Kind != blocks[0].Kind)
                throw new ArgumentException($"UF2 block {index}: inconsistent flags or family/file-size metadata.");
            if (block.Total != (uint)count || block.Number >= (uint)count)
                throw new ArgumentException($"UF2 block {index}: inconsistent block count or out-of-range block number.");
            if (seen[block.Number])
                throw new ArgumentException($"UF2 block {index}: duplicate block number.");
            loaded = checked(loaded + block.Size);
            if (loaded > ImageBounds.MaxLoadedImageBytes)
                throw new ArgumentException("Loaded image exceeds 16 MiB.");
            seen[block.Number] = true;
            blocks.Add(block);
        }
        return Merge(data, blocks);
    }

    private static void ValidateLength(long length)
    {
        if (length > 2L * ImageBounds.MaxLoadedImageBytes)
            throw new ArgumentException("UF2 input exceeds the 32 MiB limit.");
        if (length == 0 || length % Uf2Format.BlockSize != 0)
            throw new ArgumentException("UF2 input must contain complete 512-byte blocks.");
    }

    private static Block ReadBlock(byte[] data, int index)
    {
        var offset = index * Uf2Format.BlockSize;
        var block = data.AsSpan(offset, Uf2Format.BlockSize);
        if (U32(block, 0) != Uf2Format.MagicStart0 || U32(block, 4) != Uf2Format.MagicStart1 ||
            U32(block, Uf2Format.EndMagicOffset) != Uf2Format.MagicEnd)
            throw new ArgumentException($"UF2 block {index}: invalid magic.");
        var flags = U32(block, 8);
        var metadata = U32(block, 28);
        if ((flags & Uf2Format.FamilyIdFlag) != 0 && metadata == Uf2Format.Suf2Family)
            throw new ArgumentException("SUF2 packages are not firmware input; select the original BIN, HEX, ELF or ordinary UF2.");
        if (flags is not (0 or Uf2Format.FamilyIdFlag))
            throw new ArgumentException($"UF2 block {index}: unsupported flags; only ordinary main-flash UF2 without metadata extensions is supported.");
        var address = U32(block, 12);
        var size = U32(block, 16);
        if (size is 0 or > Uf2Format.MaxPayload || size % 4 != 0 || address % 4 != 0 ||
            (ulong)address + size > ImageBounds.AddressLimit)
            throw new ArgumentException($"UF2 block {index}: payload must be 4 to 476 bytes, with 4-byte-aligned length/address and no address overflow.");
        if (block[(Uf2Format.PayloadOffset + (int)size)..Uf2Format.EndMagicOffset].IndexOfAnyExcept((byte)0) >= 0)
            throw new ArgumentException($"UF2 block {index}: nonzero content padding.");
        return new Block(address, offset + Uf2Format.PayloadOffset, (int)size, U32(block, 20), U32(block, 24),
            (flags, metadata));
    }

    private static List<ImageSegment> Merge(ReadOnlySpan<byte> data, List<Block> blocks)
    {
        blocks.Sort((left, right) =>
        {
            var address = left.Address.CompareTo(right.Address);
            return address != 0 ? address : left.Offset.CompareTo(right.Offset);
        });
        ValidateRegions(blocks);
        var segments = new List<ImageSegment>();
        var first = 0;
        while (first < blocks.Count)
        {
            var next = first + 1;
            var end = (ulong)blocks[first].Address + (uint)blocks[first].Size;
            while (next < blocks.Count && blocks[next].Address == end)
                end += (uint)blocks[next++].Size;
            var content = new byte[(int)(end - blocks[first].Address)];
            var contentOffset = 0;
            for (var index = first; index < next; index++)
            {
                var block = blocks[index];
                data.Slice(block.Offset, block.Size).CopyTo(content.AsSpan(contentOffset));
                contentOffset += block.Size;
            }
            segments.Add(new ImageSegment(blocks[first].Address, content));
            first = next;
        }
        return segments;
    }

    private static void ValidateRegions(List<Block> blocks)
    {
        ulong end = 0;
        var regions = 0;
        foreach (var block in blocks)
        {
            if (block.Address < end)
                throw new ArgumentException("Overlapping loaded segments are not permitted.");
            if (regions == 0 || block.Address > end)
            {
                if (++regions > ImageBounds.MaxRegions)
                    throw new ArgumentException($"Image exceeds the .NET packer's {ImageBounds.MaxRegions:N0}-region limit.");
            }
            end = (ulong)block.Address + (uint)block.Size;
        }
    }
}

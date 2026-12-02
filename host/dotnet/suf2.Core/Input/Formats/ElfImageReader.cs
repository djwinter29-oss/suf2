// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Buffers.Binary;
using Suf2.Input.Regions;

namespace Suf2.Input.Formats;

internal static class ElfImageReader
{
    internal static List<ImageSegment> Read(string path)
    {
        using var file = File.OpenRead(path);
        CheckInputSize(file);
        var ident = ReadAt(file, 0, 16);
        if (!ident.AsSpan(0, 4).SequenceEqual(new byte[] { 0x7f, (byte)'E', (byte)'L', (byte)'F' }) ||
            ident[4] is not (1 or 2) || ident[5] != 1 || ident[6] != 1)
            throw new ArgumentException("Input must be little-endian ELF32 or ELF64.");
        var is64 = ident[4] == 2;
        var headerSize = is64 ? 64 : 52;
        var header = ReadAt(file, 0, headerSize);
        if (U16(header, 16) != 2 || U32(header, 20) != 1 ||
            U16(header, is64 ? 52 : 40) != headerSize)
            throw new ArgumentException("ELF must have a valid ET_EXEC header.");
        var phOffset = is64 ? U64(header, 32) : U32(header, 28);
        var phSize = U16(header, is64 ? 54 : 42);
        var phCount = U16(header, is64 ? 56 : 44);
        if (phCount is 0 or ushort.MaxValue || phSize != (is64 ? 56 : 32) ||
            phOffset < (ulong)headerSize)
            throw new ArgumentException("Invalid ELF program header table; extended counts are unsupported.");
        var tableSize = checked(phSize * phCount);
        var programHeaders = ReadAt(file, phOffset, tableSize);
        var segments = new List<ImageSegment>();
        ulong loaded = 0;
        for (var i = 0; i < phCount; i++)
        {
            var ph = programHeaders.AsSpan(i * phSize, phSize);
            if (U32(ph, 0) != 1)
                continue;
            var offset = is64 ? U64(ph, 8) : U32(ph, 4);
            var address = is64 ? U64(ph, 24) : U32(ph, 12);
            var filesz = is64 ? U64(ph, 32) : U32(ph, 16);
            var memsz = is64 ? U64(ph, 40) : U32(ph, 20);
            CheckBounds(file, offset, filesz);
            if (filesz > memsz)
                throw new ArgumentException("ELF PT_LOAD filesz exceeds memsz.");
            if (filesz == 0)
                continue;
            if (address >= ImageBounds.AddressLimit || filesz > ImageBounds.AddressLimit - address)
                throw new ArgumentException("ELF physical loaded range overflows 32 bits.");
            if (filesz > ImageBounds.MaxLoadedImageBytes ||
                loaded + filesz > ImageBounds.MaxLoadedImageBytes)
                throw new ArgumentException("ELF loaded image exceeds 16 MiB.");
            loaded += filesz;
            segments.Add(new ImageSegment(address, ReadAt(file, offset, (int)filesz)));
        }
        return segments;
    }

    private static void CheckBounds(FileStream file, ulong offset, ulong count)
    {
        var length = (ulong)file.Length;
        if (offset > length || count > length - offset)
            throw new ArgumentException("ELF offset or length exceeds the input file.");
    }

    private static void CheckInputSize(FileStream file)
    {
        if (file.Length > ImageBounds.MaxElfInputBytes)
            throw new ArgumentException("ELF input file exceeds 64 MiB.");
    }

    private static byte[] ReadAt(FileStream file, ulong offset, int count)
    {
        CheckBounds(file, offset, (ulong)count);
        file.Position = (long)offset;
        var bytes = new byte[count];
        file.ReadExactly(bytes);
        return bytes;
    }

    private static ushort U16(ReadOnlySpan<byte> data, int offset) =>
        BinaryPrimitives.ReadUInt16LittleEndian(data.Slice(offset, 2));
    private static uint U32(ReadOnlySpan<byte> data, int offset) =>
        BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(offset, 4));
    private static ulong U64(ReadOnlySpan<byte> data, int offset) =>
        BinaryPrimitives.ReadUInt64LittleEndian(data.Slice(offset, 8));
}

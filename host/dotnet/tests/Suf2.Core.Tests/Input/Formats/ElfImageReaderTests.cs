// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Buffers.Binary;
using Suf2.Input.Formats;
using Suf2.Input.Regions;
using Xunit;

namespace Suf2.Core.Tests.Input.Formats;

public sealed class ElfImageReaderTests
{
    private static byte[] Elf32(uint paddr, uint filesz, uint memsz, byte[] payload)
    {
        var file = new byte[52 + 32 + payload.Length];
        file[0] = 0x7f; file[1] = (byte)'E'; file[2] = (byte)'L'; file[3] = (byte)'F';
        file[4] = 1; file[5] = 1; file[6] = 1;
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(16), 2);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(20), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(28), 52);
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(40), 52);
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(42), 32);
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(44), 1);
        var ph = file.AsSpan(52);
        BinaryPrimitives.WriteUInt32LittleEndian(ph, 1);
        BinaryPrimitives.WriteUInt32LittleEndian(ph[4..], 84);
        BinaryPrimitives.WriteUInt32LittleEndian(ph[12..], paddr);
        BinaryPrimitives.WriteUInt32LittleEndian(ph[16..], filesz);
        BinaryPrimitives.WriteUInt32LittleEndian(ph[20..], memsz);
        payload.CopyTo(file, 84);
        return file;
    }

    private static byte[] Elf64(int programHeaderCount, uint paddr = 0x2000, byte[]? payload = null)
    {
        payload ??= [];
        const int headerSize = 64;
        const int programHeaderSize = 56;
        var programHeaderOffset = headerSize;
        var payloadOffset = headerSize + programHeaderCount * programHeaderSize;
        var file = new byte[payloadOffset + payload.Length];
        file[0] = 0x7f; file[1] = (byte)'E'; file[2] = (byte)'L'; file[3] = (byte)'F';
        file[4] = 2; file[5] = 1; file[6] = 1;
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(16), 2);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(20), 1);
        BinaryPrimitives.WriteUInt64LittleEndian(file.AsSpan(32), (ulong)programHeaderOffset);
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(52), headerSize);
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(54), programHeaderSize);
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(56), checked((ushort)programHeaderCount));
        if (programHeaderCount > 0 && payload.Length > 0)
        {
            var ph = file.AsSpan(programHeaderOffset, programHeaderSize);
            BinaryPrimitives.WriteUInt32LittleEndian(ph, 1);
            BinaryPrimitives.WriteUInt64LittleEndian(ph[8..], (ulong)payloadOffset);
            BinaryPrimitives.WriteUInt64LittleEndian(ph[24..], paddr);
            BinaryPrimitives.WriteUInt64LittleEndian(ph[32..], (ulong)payload.Length);
            BinaryPrimitives.WriteUInt64LittleEndian(ph[40..], (ulong)payload.Length + 4);
            payload.CopyTo(file, payloadOffset);
        }
        return file;
    }

    private static List<ImageSegment> Read(byte[] elf)
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, elf);
            return ElfImageReader.Read(path);
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static List<ImageSegment> ReadPadded(byte[] elf, long fileLength)
    {
        var path = Path.GetTempFileName();
        try
        {
            using (var file = new FileStream(path, FileMode.Create, FileAccess.Write))
            {
                file.Write(elf);
                file.SetLength(fileLength);
            }
            return ElfImageReader.Read(path);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Reads_the_physical_address_and_file_bytes_only()
    {
        var segments = Read(Elf32(0x2000, 2, 64, [7, 8]));
        var segment = Assert.Single(segments);
        Assert.Equal(0x2000UL, segment.Address);
        Assert.Equal(new byte[] { 7, 8 }, segment.Data);
    }

    [Fact]
    public void Reads_elf64_using_physical_address_and_file_bytes()
    {
        var segments = Read(Elf64(1, 0x2000, [7, 8]));
        var segment = Assert.Single(segments);
        Assert.Equal(0x2000UL, segment.Address);
        Assert.Equal(new byte[] { 7, 8 }, segment.Data);
    }

    [Fact]
    public void Reads_large_program_header_table_without_per_header_allocations()
    {
        Assert.Empty(Read(Elf64(60_000)));
    }

    [Fact]
    public void Bss_only_segments_contribute_no_image_data()
    {
        Assert.Empty(Read(Elf32(0x2000, 0, 64, [])));
    }

    [Fact]
    public void Rejects_malformed_program_headers()
    {
        Assert.Throws<ArgumentException>(() => Read(Elf32(0, 4, 2, [1, 2, 3, 4])));
        Assert.Throws<ArgumentException>(() => Read(Elf32(0, 4, 4, [1, 2])));
        Assert.Throws<ArgumentException>(() => Read(Elf32(uint.MaxValue, 2, 2, [1, 2])));
        var truncated = Elf32(0, 1, 1, [1]);
        Assert.Throws<ArgumentException>(() => Read(truncated[..60]));
    }

    [Fact]
    public void Accepts_a_source_container_larger_than_the_loaded_image_limit()
    {
        var segments = ReadPadded(Elf32(0x2000, 2, 2, [7, 8]),
            ImageBounds.MaxLoadedImageBytes + 1L);
        Assert.Equal(new byte[] { 7, 8 }, Assert.Single(segments).Data);
    }

    [Fact]
    public void Rejects_a_source_container_larger_than_64_MiB()
    {
        var error = Assert.Throws<ArgumentException>(() =>
            ReadPadded(Elf32(0x2000, 2, 2, [7, 8]), ImageBounds.MaxElfInputBytes + 1L));
        Assert.Contains("64 MiB", error.Message);
    }
}

using System.Buffers.Binary;
using Suf2.Input;
using Xunit;

namespace Suf2.Tests.Input;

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

    private static List<Segment> Read(byte[] elf)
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

    [Fact]
    public void Reads_the_physical_address_and_file_bytes_only()
    {
        var segments = Read(Elf32(0x2000, 2, 64, [7, 8]));
        var segment = Assert.Single(segments);
        Assert.Equal(0x2000UL, segment.Address);
        Assert.Equal(new byte[] { 7, 8 }, segment.Data);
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
}

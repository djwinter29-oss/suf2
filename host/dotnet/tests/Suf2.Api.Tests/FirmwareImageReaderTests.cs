// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Buffers.Binary;
using Xunit;

namespace Suf2.Api.Tests;

public sealed class FirmwareImageReaderTests
{
    [Theory]
    [InlineData(null, (byte)0xff)]
    [InlineData(0x2000UL, null)]
    [InlineData(0x100UL, (byte)0xff)]
    [InlineData(0x1000UL, (byte)0xff)]
    [InlineData(0x100000001UL, (byte)0xff)]
    [InlineData(0x1001001UL, (byte)0xff)]
    public void Load_rejects_invalid_range_options_before_accessing_the_input(ulong? end, byte? fill)
    {
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            foreach (var extension in new[] { ".bin", ".hex", ".elf", ".uf2" })
                Assert.Throws<ArgumentException>(() =>
                    FirmwareImageReader.Load(Path.Combine(directory.FullName, "missing" + extension),
                        0x1000, end, fill));
        }
        finally
        {
            directory.Delete();
        }
    }

    [Fact]
    public void Load_fills_the_requested_range_without_discarding_loaded_bytes()
    {
        var directory = Directory.CreateTempSubdirectory();
        var path = Path.Combine(directory.FullName, "image.hex");
        try
        {
            File.WriteAllText(path, HexRecord(0, 0x1000, 1) + HexRecord(0, 0x1004, 2) + HexRecord(1, 0));

            var region = Assert.Single(FirmwareImageReader.Load(path, 0x1000, 0x1006, 0xff));

            Assert.Equal(0x1000u, region.Address);
            Assert.Equal(new byte[] { 1, 0xff, 0xff, 0xff, 2, 0xff }, region.Data.ToArray());
            Assert.Throws<ArgumentException>(() => FirmwareImageReader.Load(path, 0x1000, 0x1004, 0xff));
        }
        finally
        {
            File.Delete(path);
            directory.Delete();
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

    [Fact]
    public void Load_preserves_the_requested_base_address()
    {
        var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".bin");
        var expected = new byte[] { 1, 2, 3, 4 };
        File.WriteAllBytes(path, expected);
        try
        {
            var regions = FirmwareImageReader.Load(path, 0x1000);

            var region = Assert.Single(regions);
            Assert.Equal(0x1000u, region.Address);
            Assert.Equal(expected, region.Data.ToArray());
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Load_infers_base_for_addressed_input()
    {
        var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".hex");
        File.WriteAllText(path, HexRecord(0, 0x1000, 1, 2) + HexRecord(1, 0));
        try
        {
            var region = Assert.Single(FirmwareImageReader.Load(path));
            Assert.Equal(0x1000u, region.Address);
            Assert.Equal(new byte[] { 1, 2 }, region.Data.ToArray());
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Load_requires_base_for_binary_input()
    {
        var path = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".bin");
        File.WriteAllBytes(path, [1, 2, 3]);
        try
        {
            var error = Assert.Throws<ArgumentException>(() => FirmwareImageReader.Load(path));
            Assert.Contains("explicit base address", error.Message);
        }
        finally
        {
            File.Delete(path);
        }
    }
}

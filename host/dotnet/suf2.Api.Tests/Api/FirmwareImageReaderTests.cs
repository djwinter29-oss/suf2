// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Buffers.Binary;
using Xunit;

namespace Suf2.Api.Tests.Api;

public sealed class FirmwareImageReaderTests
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

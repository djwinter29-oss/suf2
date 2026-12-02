// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Suf2.Keys;
using Xunit;

namespace Suf2.Core.Tests.Keys;

public sealed class PemFileTests
{
    [Theory]
    [InlineData(0)]
    [InlineData(16 * 1024)]
    public void Reads_bounded_ASCII_without_normalizing_line_endings(int length)
    {
        var path = Path.GetTempFileName();
        try
        {
            var text = length == 0 ? "" : "\r\n" + new string('A', length - 2);
            File.WriteAllText(path, text);
            var chars = PemFile.ReadChars(path, "Test key");
            try
            {
                Assert.Equal(text, new string(chars));
            }
            finally
            {
                Array.Clear(chars);
            }
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Rejects_oversized_or_non_ASCII_files(bool oversized)
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, oversized ? new byte[16 * 1024 + 1] : [0x80]);
            var error = Assert.Throws<ArgumentException>(() => PemFile.ReadChars(path, "Test key"));
            Assert.Contains(oversized ? "too large" : "ASCII", error.Message);
        }
        finally
        {
            File.Delete(path);
        }
    }
}

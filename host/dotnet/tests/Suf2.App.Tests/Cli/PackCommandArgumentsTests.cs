// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Suf2.App.Cli;
using Suf2.App.Workflows.Packaging;
using Xunit;

namespace Suf2.App.Tests.Cli;

public sealed class PackCommandArgumentsTests
{
    private static PackageBuildRequest Parse(params string[] extra) => PackCommandArguments.Parse(
        ["pack", "--input", "image.bin", "--output", "image.suf2", "--key", "key.pem",
         "--product", "--PRODUCT", "--key-id", "4294967295", "--family", "0", "--base", "0", .. extra]).Request;

    [Fact]
    public void Metadata_accepts_full_width_values_without_changing_names()
    {
        var options = Parse("--creator", "123456789012345", "--timestamp", "0xffffffffffffffff",
            "--security-version", "0xffffffff");
        Assert.Equal("--PRODUCT", options.Metadata.ProductName);
        Assert.Equal(uint.MaxValue, options.Metadata.SigningKeyId);
        Assert.Equal(ulong.MaxValue, options.Metadata.Timestamp);
        Assert.Equal(uint.MaxValue, options.Metadata.SecurityVersion);
        Assert.Equal("123456789012345", options.Metadata.Creator);
    }

    [Theory]
    [InlineData("--creator", "1234567890123456")]
    [InlineData("--creator", "line\nbreak")]
    [InlineData("--timestamp", "18446744073709551616")]
    [InlineData("--security-version", "-1")]
    [InlineData("--security-version", "4294967296")]
    [InlineData("--salt", "00000000000000000000000000000000")]
    [InlineData("--nonce", "000000000000000000000000")]
    [InlineData("--product-id", "00112233445566778899aabbccddeeff")]
    [InlineData("--encrypt", "unknown")]
    [InlineData("--encrypt", "all")]
    [InlineData("--master-key", "master.pem")]
    [InlineData("--end", "4096")]
    [InlineData("--fill", "255")]
    public void Invalid_or_incomplete_options_are_rejected(string name, string value)
    {
        Assert.Throws<ArgumentException>(() => Parse(name, value));
    }

    [Theory]
    [InlineData("--product", "1234567890123")]
    [InlineData("--product", "\u00e9")]
    [InlineData("--key-id", "0")]
    [InlineData("--key-id", "4294967296")]
    [InlineData("--family", "-1")]
    [InlineData("--family", "4294967296")]
    [InlineData("--input", " \t ")]
    [InlineData("--output", " \t ")]
    [InlineData("--key", " \t ")]
    public void Required_fields_are_validated(string name, string value)
    {
        var args = new[] { "pack", "--input", "a", "--output", "b", "--key", "k",
            "--product", "", "--key-id", "1", "--family", "0", "--base", "0" };
        args[Array.IndexOf(args, name) + 1] = value;
        Assert.Throws<ArgumentException>(() => PackCommandArguments.Parse(args));
    }
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Suf2.App.Cli.Keygen;
using Xunit;

namespace Suf2.App.Tests.Cli.Keygen;

public sealed class KeygenOptionsTests
{
    [Fact]
    public void Keygen_options_reject_missing_duplicate_and_conflicting_arguments()
    {
        Assert.Equal(new KeygenOptions("out", KeyGenerationMode.SigningOnly),
            KeygenOptions.Parse(["--output", "out", "--signing-only"]));
        Assert.Throws<ArgumentException>(() => KeygenOptions.Parse([]));
        Assert.Equal("Missing --output.", Assert.Throws<ArgumentException>(() =>
            KeygenOptions.Parse(["--output", " \t "])).Message);
        Assert.Throws<ArgumentException>(() => KeygenOptions.Parse(["--output", "a", "--output", "b"]));
        Assert.Throws<ArgumentException>(() => KeygenOptions.Parse(["--output", "--master-only"]));
        Assert.Throws<ArgumentException>(() =>
            KeygenOptions.Parse(["--output", "a", "--signing-only", "--signing-only"]));
        Assert.Throws<ArgumentException>(() =>
            KeygenOptions.Parse(["--output", "a", "--signing-only", "--master-only"]));
    }

    [Theory]
    [InlineData("--signing-only", "SigningOnly")]
    [InlineData("--master-only", "MasterOnly")]
    [InlineData(null, "All")]
    public void Keygen_options_resolve_one_explicit_generation_mode(string? option, string expected)
    {
        var args = option is null
            ? new[] { "--output", "out" }
            : new[] { "--output", "out", option };

        Assert.Equal(Enum.Parse<KeyGenerationMode>(expected), KeygenOptions.Parse(args).Mode);
    }
}

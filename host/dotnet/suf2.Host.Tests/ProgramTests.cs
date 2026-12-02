// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Suf2;
using Xunit;

namespace Suf2.Host.Tests;

public sealed class ProgramTests
{
    [Fact]
    public void No_arguments_start_the_desktop_app()
    {
        var plan = LaunchMode.Resolve([]);

        Assert.Equal(AppMode.Desktop, plan.Mode);
        Assert.Empty(plan.Arguments);
    }

    [Theory]
    [InlineData(new[] { "pack", "--input", "firmware.bin" }, new[] { "pack", "--input", "firmware.bin" })]
    [InlineData(new[] { "--cli", "pack", "--input", "firmware.bin" }, new[] { "pack", "--input", "firmware.bin" })]
    [InlineData(new[] { "--help" }, new[] { "--help" })]
    public void Arguments_start_the_cli(string[] args, string[] expectedCliArgs)
    {
        var plan = LaunchMode.Resolve(args);

        Assert.Equal(AppMode.Cli, plan.Mode);
        Assert.Equal(expectedCliArgs, plan.Arguments);
    }
}

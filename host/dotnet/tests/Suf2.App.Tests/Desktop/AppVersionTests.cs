// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Reflection;
using Suf2.App.Desktop;
using Xunit;

namespace Suf2.App.Tests.Desktop;

public sealed class AppVersionTests
{
    [Fact]
    public void App_and_Core_share_the_same_build_version()
    {
        var app = typeof(AppVersion).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion;
        var core = typeof(Suf2Packer).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion;

        Assert.False(string.IsNullOrWhiteSpace(app));
        Assert.Equal(app, core);
    }

    [Theory]
    [InlineData("1.2.3", "1.2.3")]
    [InlineData("1.2.3+0e2ff40c1d9a7b6e5f4a3b2c1d0e9f8a7b6c5d4e", "1.2.3")]
    [InlineData("0.0.3-dev.5+0e2ff40c1d9a7b6e5f4a3b2c1d0e9f8a7b6c5d4e", "0.0.3-dev.5+0e2ff40")]
    [InlineData("0.0.3-dev.5", "0.0.3-dev.5")]
    [InlineData(null, "unknown version")]
    public void Formats_release_and_development_versions(string? informational, string expected)
    {
        Assert.Equal(expected, AppVersion.Format(informational));
    }
}

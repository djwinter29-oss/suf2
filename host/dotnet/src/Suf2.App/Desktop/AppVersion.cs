// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Reflection;

namespace Suf2.App.Desktop;

internal static class AppVersion
{
    public static string Display { get; } = Format(
        typeof(AppVersion).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion);

    // Releases show only MAJOR.MINOR.PATCH; development builds keep a short commit to identify their source.
    internal static string Format(string? informationalVersion)
    {
        if (string.IsNullOrWhiteSpace(informationalVersion))
            return "unknown version";
        var parts = informationalVersion.Split('+', 2);
        var version = parts[0];
        if (!version.Contains('-') || parts.Length == 1)
            return version;
        var commit = parts[1].Split('.')[^1];
        return commit.Length > 7 ? $"{version}+{commit[..7]}" : $"{version}+{commit}";
    }
}

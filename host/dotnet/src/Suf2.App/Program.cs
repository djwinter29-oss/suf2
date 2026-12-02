// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Avalonia;
using Suf2.App.Cli;
using Suf2.App.Desktop;
using Suf2.App.Platform;

namespace Suf2.App;

internal enum AppMode
{
    Desktop,
    Cli
}

internal sealed record LaunchPlan(AppMode Mode, string[] Arguments);

internal static class LaunchMode
{
    internal static LaunchPlan Resolve(string[] args)
    {
        if (args.Length == 0)
            return new LaunchPlan(AppMode.Desktop, []);

        if (args[0] == "--cli")
            return new LaunchPlan(AppMode.Cli, args[1..]);

        return new LaunchPlan(AppMode.Cli, args);
    }
}

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        var launch = LaunchMode.Resolve(args);
        if (launch.Mode == AppMode.Desktop)
        {
            return AppBuilder.Configure<DesktopApplication>()
                .UsePlatformDetect()
                .StartWithClassicDesktopLifetime(args);
        }
        if (OperatingSystem.IsWindows())
            WindowsConsole.AttachParent();
        return CliRunner.Run(launch.Arguments);
    }
}

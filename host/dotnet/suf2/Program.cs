// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Avalonia;
using Suf2.Cli;
using Suf2.Desktop;

namespace Suf2;

internal enum AppMode
{
    Dashboard,
    Cli
}

internal sealed record LaunchPlan(AppMode Mode, string[] Arguments);

internal static class LaunchMode
{
    internal static LaunchPlan Resolve(string[] args)
    {
        if (args.Length == 0)
            return new LaunchPlan(AppMode.Dashboard, []);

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
        if (launch.Mode == AppMode.Dashboard)
        {
            return AppBuilder.Configure<App>()
                .UsePlatformDetect()
                .StartWithClassicDesktopLifetime(args);
        }
        return CliRunner.Run(launch.Arguments);
    }
}

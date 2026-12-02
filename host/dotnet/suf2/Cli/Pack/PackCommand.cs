// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Suf2.Packaging;

namespace Suf2.Cli.Pack;

internal static class PackCommand
{
    internal static void Run(string[] args)
    {
        var result = PackageBuildService.Build(PackArguments.Parse(args));
        Console.WriteLine($"Created signed package: {result.ImageBytes} image bytes in " +
            $"{result.RegionCount} region(s); encryption: {result.Encryption.ToString().ToLowerInvariant()}.");
    }
}

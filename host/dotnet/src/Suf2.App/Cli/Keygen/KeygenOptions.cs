// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
namespace Suf2.App.Cli.Keygen;

internal sealed record KeygenOptions(string Output, KeyGenerationMode Mode)
{
    internal static KeygenOptions Parse(string[] args)
    {
        string? output = null;
        string? selectedMode = null;
        var mode = KeyGenerationMode.All;
        for (var i = 0; i < args.Length;)
        {
            var option = args[i];
            if (option == "--output" && output is null)
            {
                if (i + 1 == args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    throw new ArgumentException("Unknown, duplicate or incomplete option; use --help.");
                output = args[i + 1];
                i += 2;
            }
            else if (option is "--signing-only" or "--master-only")
            {
                if (selectedMode is not null)
                    throw new ArgumentException(selectedMode == option
                        ? "Unknown, duplicate or incomplete option; use --help."
                        : "Use only one of --signing-only and --master-only.");
                selectedMode = option;
                mode = option == "--signing-only"
                    ? KeyGenerationMode.SigningOnly
                    : KeyGenerationMode.MasterOnly;
                i++;
            }
            else
                throw new ArgumentException("Unknown, duplicate or incomplete option; use --help.");
        }
        if (string.IsNullOrWhiteSpace(output))
            throw new ArgumentException("Missing --output.");
        return new KeygenOptions(output, mode);
    }
}

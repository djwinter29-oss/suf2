// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Suf2.App.Cli.Keygen;
using Suf2.App.Workflows.Packaging;
using Suf2.App.Diagnostics;

namespace Suf2.App.Cli;

internal static class CliRunner
{
    internal static int Run(string[] args)
    {
        try
        {
            if (args.Length == 0 ||
                args.Length == 1 && args[0] is "--help" or "-h" ||
                args.Length == 2 && args[0] is "pack" or "keygen" && args[1] is "--help" or "-h")
            {
                Console.WriteLine(HelpText.Text);
                return 0;
            }
            if (args[0] == "keygen")
            {
                var keygen = KeygenOptions.Parse(args[1..]);
                KeyGenerator.Run(keygen.Output, keygen.Mode);
                Console.WriteLine("Created local key material. Never use it in production.");
                return 0;
            }
            var arguments = PackCommandArguments.Parse(args);
            var result = PackageBuildWorkflow.BuildToFile(arguments.Request, arguments.OutputPath);
            Console.WriteLine(result.Summary);
            return 0;
        }
        catch (Exception ex) when (OperationErrors.IsExpected(ex))
        {
            Console.Error.WriteLine($"Error: {FormatError(ex)}");
            return 1;
        }
    }

    internal static string FormatError(Exception error)
    {
        ArgumentNullException.ThrowIfNull(error);
        return error is IOException { InnerException: AggregateException }
            ? error.Message
            : OperationErrors.Message(error);
    }
}

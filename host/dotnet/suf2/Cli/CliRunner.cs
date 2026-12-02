// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Security.Cryptography;
using Suf2.Cli.Keygen;
using Suf2.Cli.Pack;

namespace Suf2.Cli;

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
                KeyGenerator.Run(keygen.Output, keygen.SigningOnly, keygen.MasterOnly);
                Console.WriteLine("Created local key material. Never use it in production.");
                return 0;
            }
            PackCommand.Run(args);
            return 0;
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or OverflowException
            or IOException or UnauthorizedAccessException or CryptographicException)
        {
            // Crypto provider exceptions can contain details of the imported key.
            var message = ex is CryptographicException
                ? "Invalid key or cryptographic operation failed."
                : ex is IOException { InnerException: AggregateException }
                    ? ex.Message
                : ex is IOException or UnauthorizedAccessException
                    ? "Cannot read input/keys or create output (existing outputs are not overwritten)."
                    : ex.Message;
            Console.Error.WriteLine($"Error: {message}");
            return 1;
        }
    }
}

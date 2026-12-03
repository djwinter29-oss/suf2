// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Suf2.App.Workflows.Packaging;

namespace Suf2.App.Cli;

internal sealed record PackCommandArguments(PackageBuildRequest Request, string OutputPath)
{
    internal static PackCommandArguments Parse(string[] args)
    {
        if (args.Length == 0 || args[0] != "pack")
            throw new ArgumentException("Expected 'pack' or 'keygen'; use --help for usage.");
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        var allowed = new HashSet<string>
            { "--input", "--output", "--key", "--product", "--key-id", "--family",
              "--base", "--end", "--fill", "--security-version", "--timestamp",
              "--creator", "--encrypt", "--master-key", "--master-key-id" };
        for (var i = 1; i < args.Length; i += 2)
        {
            if (!allowed.Contains(args[i]) || i + 1 == args.Length ||
                args[i + 1].StartsWith("--", StringComparison.Ordinal) &&
                    args[i] is not ("--product" or "--creator") ||
                !values.TryAdd(args[i], args[i + 1]))
                throw new ArgumentException("Unknown, duplicate or incomplete option; use --help.");
        }
        string Required(string name, bool empty = false) =>
            values.TryGetValue(name, out var value) && (empty || value.Length > 0) &&
                (name is not ("--input" or "--output" or "--key") || !string.IsNullOrWhiteSpace(value))
            ? value : throw new ArgumentException($"Missing {name}.");
        var encryption = values.GetValueOrDefault("--encrypt", "none") switch
        {
            "none" => Suf2EncryptionMode.None,
            "firmware" => Suf2EncryptionMode.Firmware,
            "all" => Suf2EncryptionMode.All,
            _ => throw new ArgumentException("--encrypt must be none, firmware or all.")
        };
        string? Optional(string name) => values.TryGetValue(name, out var value) ? value : null;
        var inputPath = Required("--input");
        var outputPath = Required("--output");
        var request = PackageBuildRequest.Parse(new PackageBuildInput
        {
            InputPath = inputPath,
            SigningKeyPath = Required("--key"),
            ProductName = Required("--product", empty: true),
            SigningKeyId = Required("--key-id"),
            FamilyId = Required("--family"),
            BaseAddress = Required("--base"),
            EndAddress = Optional("--end"),
            FillByte = Optional("--fill"),
            SecurityVersion = values.GetValueOrDefault("--security-version", "0"),
            Timestamp = values.GetValueOrDefault("--timestamp", "0"),
            Creator = values.GetValueOrDefault("--creator", ""),
            Encryption = encryption,
            MasterKeyPath = Optional("--master-key"),
            MasterKeyId = Optional("--master-key-id")
        });
        return new PackCommandArguments(request, outputPath);
    }
}

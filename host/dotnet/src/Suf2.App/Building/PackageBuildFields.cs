// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
namespace Suf2.App.Building;

internal sealed record PackageBuildFields
{
    internal required string InputPath { get; init; }
    internal required string OutputPath { get; init; }
    internal required string SigningKeyPath { get; init; }
    internal required string ProductName { get; init; }
    internal required string SigningKeyId { get; init; }
    internal required string FamilyId { get; init; }
    internal string? BaseAddress { get; init; }
    internal string? EndAddress { get; init; }
    internal string? FillByte { get; init; }
    internal string SecurityVersion { get; init; } = "0";
    internal string Timestamp { get; init; } = "0";
    internal string Creator { get; init; } = "";
    internal Suf2EncryptionMode Encryption { get; init; }
    internal string? MasterKeyPath { get; init; }
    internal string? MasterKeyId { get; init; }
}

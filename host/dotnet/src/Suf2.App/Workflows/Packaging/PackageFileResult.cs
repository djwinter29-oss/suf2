// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
namespace Suf2.App.Workflows.Packaging;

internal sealed record PackageFileResult(
    string OutputPath,
    long ImageBytes,
    int RegionCount,
    Suf2EncryptionMode Encryption)
{
    internal string Summary => $"Created signed package: {ImageBytes} image bytes in " +
        $"{RegionCount} region(s); encryption: {Encryption.ToString().ToLowerInvariant()}.";
}

// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Suf2.Cli.Pack;

namespace Suf2.Core.Tests.Packaging;

internal static class PackageTestOptions
{
    public static PackOptions Parse(params string[] extra) => PackOptions.Parse(
        ["pack", "--input", "image.bin", "--output", "image.suf2", "--key", "key.pem",
         "--product", "", "--key-id", "4294967295", "--family", "0", "--base", "0", .. extra]);
}

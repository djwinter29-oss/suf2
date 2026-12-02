// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Text;

namespace Suf2.Format;

internal static class ManifestFields
{
    internal static byte[] Ascii(string value, int maximum, string name)
    {
        if (value.Length > maximum || value.Any(c => c is < ' ' or > '~'))
            throw new ArgumentException($"{name} must contain at most {maximum} printable ASCII characters");
        return Encoding.ASCII.GetBytes(value);
    }
}

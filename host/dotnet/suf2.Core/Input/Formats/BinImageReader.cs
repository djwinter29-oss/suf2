// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Suf2.Input.Regions;

namespace Suf2.Input.Formats;

internal static class BinImageReader
{
    internal static List<ImageSegment> Read(string path, uint baseAddress)
    {
        using var file = File.OpenRead(path);
        if (file.Length is 0 or > ImageBounds.MaxLoadedImageBytes ||
            (ulong)file.Length + baseAddress > ImageBounds.AddressLimit)
            throw new ArgumentException("BIN is empty, exceeds 16 MiB or overflows the address range.");
        var data = new byte[(int)file.Length];
        file.ReadExactly(data);
        if (file.ReadByte() != -1)
            throw new ArgumentException("BIN changed while reading.");
        return [new ImageSegment(baseAddress, data)];
    }
}

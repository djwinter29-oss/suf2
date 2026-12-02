// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Suf2.Packaging;

namespace Suf2;

/// <summary>A completed signed package that can be saved without loading keys or signing again.</summary>
public sealed class Suf2Package
{
    private readonly byte[] _data;

    internal Suf2Package(byte[] data) => _data = data;

    /// <summary>
    /// Gets the complete package bytes. Treat this view as immutable; read-only memory does
    /// not prevent deliberate low-level access to its backing array.
    /// </summary>
    public ReadOnlyMemory<byte> Data => _data;

    /// <summary>Saves these exact bytes to a new file without replacing an existing file.</summary>
    /// <param name="path">Destination path. Existing files are never overwritten.</param>
    /// <exception cref="ArgumentException">The path is empty or invalid.</exception>
    /// <exception cref="IOException">Writing fails; an inner aggregate preserves any cleanup failures.</exception>
    public void WriteExclusive(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        Suf2PackageWriter.WriteExclusive(path, output => output.Write(_data));
    }
}

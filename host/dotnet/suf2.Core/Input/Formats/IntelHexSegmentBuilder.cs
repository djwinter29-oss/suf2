// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Suf2.Input.Regions;

namespace Suf2.Input.Formats;

internal sealed class IntelHexSegmentBuilder
{
    private byte[] _data;
    private int _length;

    internal IntelHexSegmentBuilder(ulong address, ReadOnlySpan<byte> data)
    {
        Address = address;
        _data = new byte[Math.Max(data.Length, 16)];
        Append(data);
    }

    internal ulong Address { get; }
    internal ulong End => Address + (ulong)_length;
    internal ReadOnlySpan<byte> Data => _data.AsSpan(0, _length);

    internal void Append(ReadOnlySpan<byte> data)
    {
        var required = checked(_length + data.Length);
        if (required > _data.Length)
            Array.Resize(ref _data, Math.Max(required, checked(_data.Length * 2)));
        data.CopyTo(_data.AsSpan(_length));
        _length = required;
    }

    internal ImageSegment Build() => new(Address, Data.ToArray());
}

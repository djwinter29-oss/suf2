// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Suf2.Input.Regions;

namespace Suf2;

/// <summary>A copied firmware byte range at its original 32-bit execution address.</summary>
public sealed class FirmwareRegion
{
    private readonly byte[] _data;

    /// <summary>Creates a region and copies its data.</summary>
    /// <param name="address">The first execution address represented by the data.</param>
    /// <param name="data">Nonempty firmware bytes contained within the 32-bit address space.</param>
    /// <exception cref="ArgumentException">The data is empty or extends beyond the 32-bit address space.</exception>
    public FirmwareRegion(uint address, ReadOnlySpan<byte> data)
    {
        Validate(address, data);
        Address = address;
        _data = data.ToArray();
    }

    private FirmwareRegion(uint address, byte[] data)
    {
        ArgumentNullException.ThrowIfNull(data);
        Validate(address, data);
        Address = address;
        _data = data;
    }

    /// <summary>Gets the first execution address represented by the data.</summary>
    public uint Address { get; }

    /// <summary>
    /// Gets the copied region data through a read-only memory view. Treat the view as immutable;
    /// read-only memory is an API contract and does not prevent deliberate access to its backing array.
    /// </summary>
    public ReadOnlyMemory<byte> Data => _data;

    internal byte[] Buffer => _data;

    internal static FirmwareRegion FromOwned(ImageSegment segment) =>
        new(checked((uint)segment.Address), segment.Data);

    private static void Validate(uint address, ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
            throw new ArgumentException("Firmware region data must not be empty.", nameof(data));
        if ((ulong)data.Length > ImageBounds.AddressLimit - address)
            throw new ArgumentException("Firmware region extends beyond the 32-bit address space.", nameof(data));
    }
}

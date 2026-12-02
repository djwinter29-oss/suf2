using Suf2.Input;

namespace Suf2;

/// <summary>A copied firmware byte range at its original 32-bit execution address.</summary>
public sealed class FirmwareRegion
{
    private readonly byte[] _data;

    /// <summary>Creates a region and copies its data.</summary>
    /// <param name="address">The first execution address represented by the data.</param>
    /// <param name="data">Nonempty firmware bytes.</param>
    public FirmwareRegion(uint address, ReadOnlySpan<byte> data)
        : this(address, data.ToArray())
    {
    }

    private FirmwareRegion(uint address, byte[] data)
    {
        Address = address;
        _data = data;
    }

    /// <summary>Gets the first execution address represented by the data.</summary>
    public uint Address { get; }

    /// <summary>Gets the region's data through a read-only memory view.</summary>
    public ReadOnlyMemory<byte> Data => _data;

    internal byte[] Buffer => _data;

    internal static FirmwareRegion FromOwned(Segment segment) =>
        new(checked((uint)segment.Address), segment.Data);
}

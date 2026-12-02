namespace Suf2.Input;

internal static class BinaryImageReader
{
    internal static List<Segment> Read(string path, uint baseAddress)
    {
        using var file = File.OpenRead(path);
        if (file.Length is 0 or > ImageLimits.MaxImageSize ||
            (ulong)file.Length + baseAddress > ImageLimits.AddressLimit)
            throw new ArgumentException("BIN is empty, exceeds 16 MiB or overflows the address range.");
        var data = new byte[(int)file.Length];
        file.ReadExactly(data);
        if (file.ReadByte() != -1)
            throw new ArgumentException("BIN changed while reading.");
        return [new Segment(baseAddress, data)];
    }
}

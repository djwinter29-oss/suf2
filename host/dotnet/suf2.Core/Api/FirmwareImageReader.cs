using Suf2.Input;

namespace Suf2;

/// <summary>Loads supported firmware file formats into address-preserving regions.</summary>
public static class FirmwareImageReader
{
    /// <summary>Reads a BIN, Intel HEX, ELF, or ordinary UF2 image.</summary>
    /// <param name="path">Path to the input image. Its extension selects the format.</param>
    /// <param name="baseAddress">Expected lowest loaded address; BIN data is mapped at this address.</param>
    /// <param name="end">Optional exclusive end address for an explicitly filled image.</param>
    /// <param name="fill">Optional fill byte; must be supplied together with <paramref name="end"/>.</param>
    /// <returns>Address-preserving regions, with adjacent ranges merged.</returns>
    /// <exception cref="ArgumentException">The image is malformed or violates address/range limits.</exception>
    /// <exception cref="IOException">The input file cannot be read.</exception>
    public static IReadOnlyList<FirmwareRegion> Load(string path, uint baseAddress,
        ulong? end = null, byte? fill = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var image = ImageReader.Read(path, baseAddress, end, fill);
        return Array.AsReadOnly(image.Select(FirmwareRegion.FromOwned).ToArray());
    }
}

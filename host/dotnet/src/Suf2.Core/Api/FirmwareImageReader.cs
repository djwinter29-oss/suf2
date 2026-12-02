// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using Suf2.Input;
using Suf2.Input.Regions;

namespace Suf2;

/// <summary>Loads supported firmware file formats into address-preserving regions.</summary>
public static class FirmwareImageReader
{
    /// <summary>Reads an addressed image and infers its lowest loaded address.</summary>
    /// <param name="path">Path to an Intel HEX, ELF, or ordinary UF2 image.</param>
    /// <returns>Address-preserving regions, with adjacent ranges merged.</returns>
    /// <exception cref="ArgumentException">The image is BIN, malformed, or violates address/range limits.</exception>
    /// <exception cref="IOException">The input file cannot be read.</exception>
    public static IReadOnlyList<FirmwareRegion> Load(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        return ToRegions(ImageReader.Read(path, null, null, null));
    }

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
        return ToRegions(ImageReader.Read(path, baseAddress, end, fill));
    }

    private static IReadOnlyList<FirmwareRegion> ToRegions(List<ImageSegment> image)
    {
        var regions = new FirmwareRegion[image.Count];
        for (var i = 0; i < regions.Length; i++)
            regions[i] = FirmwareRegion.FromOwned(image[i]);
        return Array.AsReadOnly(regions);
    }
}

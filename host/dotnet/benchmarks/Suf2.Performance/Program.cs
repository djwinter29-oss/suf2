// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Suf2;

internal static class Program
{
    private const int ImageSize = 1024 * 1024;
    private const int HexRecordSize = 128;
    private const uint BaseAddress = 0x10000000;

    private static int Main(string[] args)
    {
        var iterations = ParseIterations(args);
        var directory = Directory.CreateTempSubdirectory("suf2-dotnet-performance-");
        try
        {
            Run(directory.FullName, iterations);
            return 0;
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static void Run(string directory, int iterations)
    {
        var image = new byte[ImageSize];
        new Random(0x5F2).NextBytes(image);
        var binaryPath = Path.Combine(directory, "image.bin");
        var hexPath = Path.Combine(directory, "image.hex");
        File.WriteAllBytes(binaryPath, image);
        WriteIntelHex(hexPath, image);

        using var signingKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var metadata = new Suf2PackageMetadata("benchmark", "local", 1, 0, 0, 1);
        var regions = new[] { new FirmwareRegion(BaseAddress, image) };
        var signed = new Suf2PackOptions(regions, metadata, signingKey);
        var masterKeyBytes = new byte[32];
        RandomNumberGenerator.Fill(masterKeyBytes);
        using var masterKey = new Suf2MasterKey(masterKeyBytes);
        CryptographicOperations.ZeroMemory(masterKeyBytes);
        var encrypted = new Suf2PackOptions(regions, metadata, signingKey)
        {
            Encryption = Suf2EncryptionMode.All,
            MasterKey = masterKey,
            MasterKeyId = 1
        };

        Console.WriteLine($"Runtime: {Environment.Version}; OS: {Environment.OSVersion}; architecture: {System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture}");
        Console.WriteLine($"Payload: {ImageSize:N0} bytes; samples: {iterations}; input files are warm-cache after warmup.");
        Measure("BIN import", ImageSize, iterations,
            () => FirmwareImageReader.Load(binaryPath, BaseAddress));
        Measure("Intel HEX import (128-byte records)", ImageSize, iterations,
            () => FirmwareImageReader.Load(hexPath));
        Measure("Signed WriteTo(Stream.Null)", ImageSize, iterations,
            () => Suf2Packer.WriteTo(Stream.Null, signed));
        Measure("Encrypted WriteTo(Stream.Null)", ImageSize, iterations,
            () => Suf2Packer.WriteTo(Stream.Null, encrypted));
        Measure("Signed Build (in-memory)", ImageSize, iterations,
            () => Suf2Packer.Build(signed));
        Measure("Encrypted Build (in-memory)", ImageSize, iterations,
            () => Suf2Packer.Build(encrypted));
    }

    private static void Measure(string name, int payloadBytes, int iterations, Action operation)
    {
        for (var i = 0; i < 3; i++)
            operation();

        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();

        var samples = new double[iterations];
        long allocatedBytes = 0;
        for (var i = 0; i < iterations; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            var start = Stopwatch.GetTimestamp();
            operation();
            samples[i] = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
            allocatedBytes += GC.GetAllocatedBytesForCurrentThread() - before;
        }

        Array.Sort(samples);
        var medianMilliseconds = samples.Length % 2 == 0
            ? (samples[samples.Length / 2 - 1] + samples[samples.Length / 2]) / 2
            : samples[samples.Length / 2];
        var mebibytesPerSecond = payloadBytes / (medianMilliseconds / 1000) / (1024 * 1024);
        var averageAllocated = allocatedBytes / iterations;
        Console.WriteLine(
            $"{name}: median {medianMilliseconds:F2} ms (range {samples[0]:F2}-{samples[^1]:F2}), " +
            $"{mebibytesPerSecond:F1} MiB/s, {averageAllocated:N0} allocated bytes/op");
    }

    private static void WriteIntelHex(string path, ReadOnlySpan<byte> image)
    {
        using var writer = new StreamWriter(path, append: false, Encoding.ASCII);
        var activeUpper = -1;
        Span<byte> upperBytes = stackalloc byte[2];
        for (var offset = 0; offset < image.Length; offset += HexRecordSize)
        {
            var upper = offset >> 16;
            if (upper != activeUpper)
            {
                BinaryPrimitives.WriteUInt16BigEndian(upperBytes, (ushort)upper);
                WriteRecord(writer, 4, 0, upperBytes);
                activeUpper = upper;
            }

            var count = Math.Min(HexRecordSize, image.Length - offset);
            WriteRecord(writer, 0, (ushort)offset, image.Slice(offset, count));
        }
        WriteRecord(writer, 1, 0, ReadOnlySpan<byte>.Empty);
    }

    private static void WriteRecord(StreamWriter writer, byte type, ushort address, ReadOnlySpan<byte> data)
    {
        Span<byte> record = stackalloc byte[data.Length + 5];
        record[0] = (byte)data.Length;
        BinaryPrimitives.WriteUInt16BigEndian(record[1..], address);
        record[3] = type;
        data.CopyTo(record[4..]);
        var checksum = 0;
        foreach (var value in record[..^1])
            checksum += value;
        record[^1] = unchecked((byte)-checksum);
        writer.Write(':');
        writer.Write(Convert.ToHexString(record));
        writer.Write('\n');
    }

    private static int ParseIterations(string[] args)
    {
        if (args.Length == 0)
            return 15;
        if (args.Length == 2 && args[0] == "--iterations" &&
            int.TryParse(args[1], NumberStyles.None, CultureInfo.InvariantCulture, out var iterations) &&
            iterations is >= 5 and <= 101)
            return iterations;
        throw new ArgumentException("Usage: Suf2.Performance [--iterations 5..101]");
    }
}

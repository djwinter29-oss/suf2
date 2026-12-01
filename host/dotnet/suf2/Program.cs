using System.Buffers.Binary;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Avalonia;

namespace Suf2;

internal static class Program
{
    internal const int MaxImageSize = 16 * 1024 * 1024;
    internal const ulong AddressLimit = 1UL << 32;

    private const string Help = """
        SUF2 packer (current draft profile)
        Usage:
          suf2 [--cli] pack --input firmware.{bin,hex,elf} --output firmware.suf2
            --key signing-private.pem --product <name> --key-id <nonzero u32>
            --family <u32> --base <0x...>
            [--end <exclusive address>] [--fill <byte>]
            [--security-version <u32>] [--timestamp <u64>] [--creator <name>]
            [--encrypt none|firmware|all --master-key <PEM> --master-key-id <nonzero u32>]
          suf2 [--cli] keygen --output <directory> [--signing-only|--master-only]
          suf2 [--cli] --help

        All addresses are decimal or 0x-prefixed hexadecimal. The base is required.
        Fill is a decimal or 0x-prefixed byte (0..255).
        Sparse regions are preserved. Filling requires BOTH --end and --fill.
        Product names are 0..12 printable ASCII characters; creators are 0..15.
        Signing/master-key IDs are provisioned labels, not hashes; no bytes are rebased.
        Images are limited to 16 MiB. Only unencrypted PKCS#8 P-256 private PEM keys
        are accepted. Output is created exclusively; existing files are never replaced.
        Encryption needs a SUF2 AES-256 MASTER KEY PEM bundle, not a legacy AES key.
        Salts are generated afresh; user-supplied salts and nonces are not supported.
        Keygen creates local test keys: signing-private.pem, signing-public.pem and
        master-key.pem. The master bundle is marked test-only. Never use these in products.
        The output directory is required. Existing keys are never replaced.
        On Unix, new directories use 0700 and files 0600; existing directories must
        not allow group or other access. On Windows, protect the directory with ACLs.
        Use --help to show this text.
        """;

    private static int Main(string[] args)
    {
        var launch = LaunchMode.Resolve(args);
        if (launch.Mode == AppMode.Dashboard)
        {
            return AppBuilder.Configure<App>()
                .UsePlatformDetect()
                .StartWithClassicDesktopLifetime(args);
        }

        return RunCli(launch.Arguments);
    }

    private static int RunCli(string[] args)
    {
        byte[]? masterKey = null;
        try
        {
            if (args.Length == 0 ||
                args.Length == 1 && args[0] is "--help" or "-h" ||
                args.Length == 2 && args[0] is "pack" or "keygen" && args[1] is "--help" or "-h")
            {
                Console.WriteLine(Help);
                return 0;
            }
            if (args[0] == "keygen")
            {
                KeyGenerator.Run(args[1..]);
                Console.WriteLine("Created local key material. Never use it in production.");
                return 0;
            }
            var options = Options.Parse(args);
            var image = ImageReader.Read(options);
            using var key = ReadKey(options.Key);
            if (options.MasterKey is not null)
                masterKey = MasterKeyReader.Read(options.MasterKey);
            var manifest = PackageWriter.Manifest(image, options, key);
            PackageWriter.Write(options, image, manifest, masterKey);
            Console.WriteLine($"Created signed package: {image.Sum(region => region.Data.Length)} " +
                $"image bytes in {image.Count} region(s); encryption: {options.Encrypt.ToString().ToLowerInvariant()}.");
            return 0;
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or OverflowException
            or IOException or UnauthorizedAccessException or CryptographicException)
        {
            // Crypto provider exceptions can contain details of the imported key.
            var message = ex is CryptographicException
                ? "Invalid key or cryptographic operation failed."
                : ex is IOException or UnauthorizedAccessException
                    ? "Cannot read input/keys or create output (existing outputs are not overwritten)."
                    : ex.Message;
            Console.Error.WriteLine($"Error: {message}");
            return 1;
        }
        finally
        {
            if (masterKey is not null)
                CryptographicOperations.ZeroMemory(masterKey);
        }
    }

    private static ECDsa ReadKey(string path)
    {
        using var file = File.OpenRead(path);
        if (file.Length > 16 * 1024)
            throw new ArgumentException("Signing key PEM is too large.");
        using var reader = new StreamReader(file, Encoding.ASCII, false);
        var pem = reader.ReadToEnd().Trim();
        const string begin = "-----BEGIN PRIVATE KEY-----";
        const string end = "-----END PRIVATE KEY-----";
        if (!pem.StartsWith(begin, StringComparison.Ordinal) ||
            !pem.EndsWith(end, StringComparison.Ordinal))
            throw new ArgumentException("Key must be one unencrypted PKCS#8 PRIVATE KEY PEM.");
        byte[] der;
        try
        {
            der = Convert.FromBase64String(pem[begin.Length..^end.Length]);
        }
        catch (FormatException)
        {
            throw new ArgumentException("Invalid PKCS#8 private PEM.");
        }
        var key = ECDsa.Create();
        try
        {
            key.ImportPkcs8PrivateKey(der, out var bytesRead);
            if (bytesRead != der.Length ||
                key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7")
                throw new ArgumentException("Key must use the named P-256 curve.");
            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(der);
        }
    }

}

internal enum EncryptionMode { None, Firmware, All }

internal sealed record Options(string Input, string Output, string Key, string Product,
    uint KeyId, uint Family, uint Base, ulong? End, byte? Fill, uint SecurityVersion,
    ulong Timestamp, string Creator, EncryptionMode Encrypt, string? MasterKey, uint? MasterKeyId)
{
    internal static Options Parse(string[] args)
    {
        if (args.Length == 0 || args[0] != "pack")
            throw new ArgumentException("Expected 'pack' or 'keygen'; use --help for usage.");
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        var allowed = new HashSet<string>
            { "--input", "--output", "--key", "--product", "--key-id", "--family",
              "--base", "--end", "--fill", "--security-version", "--timestamp",
              "--creator", "--encrypt", "--master-key", "--master-key-id" };
        for (var i = 1; i < args.Length; i += 2)
        {
            if (!allowed.Contains(args[i]) || i + 1 == args.Length ||
                args[i + 1].StartsWith("--", StringComparison.Ordinal) &&
                    args[i] is not ("--product" or "--creator") ||
                !values.TryAdd(args[i], args[i + 1]))
                throw new ArgumentException("Unknown, duplicate or incomplete option; use --help.");
        }
        string Required(string name, bool empty = false) =>
            values.TryGetValue(name, out var value) && (empty || value.Length > 0)
            ? value : throw new ArgumentException($"Missing {name}.");
        var input = Required("--input");
        var output = Required("--output");
        var key = Required("--key");
        var product = Required("--product", empty: true);
        Name(product, 12, "Product name");
        var keyId = (uint)Number(Required("--key-id"), uint.MaxValue, "signing-key ID");
        if (keyId == 0)
            throw new ArgumentException("Signing-key ID must be nonzero.");
        var family = (uint)Number(Required("--family"), uint.MaxValue, "family");
        var securityVersion = (uint)Number(values.GetValueOrDefault("--security-version", "0"),
            uint.MaxValue, "security version");
        var timestamp = Number(values.GetValueOrDefault("--timestamp", "0"), ulong.MaxValue, "timestamp");
        var creator = values.GetValueOrDefault("--creator", "");
        Name(creator, 15, "Creator");
        var encrypt = values.GetValueOrDefault("--encrypt", "none") switch
        {
            "none" => EncryptionMode.None,
            "firmware" => EncryptionMode.Firmware,
            "all" => EncryptionMode.All,
            _ => throw new ArgumentException("--encrypt must be none, firmware or all.")
        };
        string? masterKey = null;
        uint? masterKeyId = null;
        if (encrypt == EncryptionMode.None)
        {
            if (values.ContainsKey("--master-key") || values.ContainsKey("--master-key-id"))
                throw new ArgumentException("Master-key options require --encrypt firmware or all.");
        }
        else
        {
            masterKey = Required("--master-key");
            masterKeyId = (uint)Number(Required("--master-key-id"), uint.MaxValue, "master-key ID");
            if (masterKeyId == 0)
                throw new ArgumentException("Master-key ID must be nonzero.");
        }
        var baseValue = Number(Required("--base"), uint.MaxValue, "base");
        ulong? end = values.TryGetValue("--end", out var endText)
            ? Number(endText, Program.AddressLimit, "end") : null;
        byte? fill = values.TryGetValue("--fill", out var fillText)
            ? (byte)Number(fillText, byte.MaxValue, "fill") : null;
        if (fill.HasValue && !end.HasValue)
            throw new ArgumentException("--fill requires --end.");
        if (end.HasValue && !fill.HasValue)
            throw new ArgumentException("--end requires --fill.");
        if (end.HasValue && end.Value <= baseValue)
            throw new ArgumentException("--end must be greater than --base.");
        return new Options(input, output, key, product, keyId, family, (uint)baseValue,
            end, fill, securityVersion, timestamp, creator, encrypt, masterKey, masterKeyId);
    }

    internal static byte[] Name(string value, int maximum, string name)
    {
        if (value.Length > maximum || value.Any(c => c is < ' ' or > '~'))
            throw new ArgumentException($"{name} must contain at most {maximum} printable ASCII characters");
        return Encoding.ASCII.GetBytes(value);
    }

    private static ulong Number(string text, ulong max, string name)
    {
        var hex = text.StartsWith("0x", StringComparison.OrdinalIgnoreCase);
        var digits = hex ? text[2..] : text;
        if (digits.Length == 0 || !digits.All(c => hex ? Uri.IsHexDigit(c) : c is >= '0' and <= '9') ||
            !ulong.TryParse(digits, hex ? NumberStyles.AllowHexSpecifier : NumberStyles.None,
                CultureInfo.InvariantCulture, out var value) || value > max)
            throw new ArgumentException($"Invalid {name} value.");
        return value;
    }
}

internal sealed record Segment(ulong Address, byte[] Data);

internal static class ImageReader
{
    internal static List<Segment> Read(Options options)
    {
        List<Segment> segments = Path.GetExtension(options.Input).ToLowerInvariant() switch
        {
            ".bin" => ReadBin(options),
            ".hex" => ReadHex(options.Input),
            ".elf" => ReadElf(options.Input),
            _ => throw new ArgumentException("Input extension must be .bin, .hex or .elf.")
        };
        var regions = Normalize(segments);
        if (regions[0].Address != options.Base)
            throw new ArgumentException("--base must equal the lowest loaded physical address.");
        if (!options.End.HasValue && !options.Fill.HasValue)
            return regions;
        if (options.End is not { } end || options.Fill is not { } fill)
            throw new ArgumentException("Gap filling requires both --end and --fill.");
        if (end < regions[^1].Address + (ulong)regions[^1].Data.Length || end > Program.AddressLimit)
            throw new ArgumentException("Selected range would discard loaded bytes.");
        var length = end - options.Base;
        if (length is 0 or > Program.MaxImageSize)
            throw new ArgumentException("Image must contain 1 byte to 16 MiB.");
        var image = new byte[(int)length];
        Array.Fill(image, fill);
        foreach (var segment in regions)
            segment.Data.CopyTo(image, (int)(segment.Address - options.Base));
        return [new Segment(options.Base, image)];
    }

    internal static List<Segment> Normalize(List<Segment> segments)
    {
        if (segments.Count == 0)
            throw new ArgumentException("Input has no loaded bytes.");
        segments.Sort((a, b) => a.Address.CompareTo(b.Address));
        ulong previousEnd = 0;
        ulong total = 0;
        foreach (var segment in segments)
        {
            if (segment.Data.Length == 0 || segment.Address >= Program.AddressLimit ||
                (ulong)segment.Data.Length > Program.AddressLimit - segment.Address)
                throw new ArgumentException("Loaded region is empty or overflows 32 bits.");
            if (segment.Address < previousEnd)
                throw new ArgumentException("Overlapping loaded segments are not permitted.");
            previousEnd = segment.Address + (ulong)segment.Data.Length;
            total += (ulong)segment.Data.Length;
            if (total > Program.MaxImageSize)
                throw new ArgumentException("Loaded image exceeds 16 MiB.");
        }
        var regions = new List<Segment>();
        for (var first = 0; first < segments.Count;)
        {
            var next = first + 1;
            var end = segments[first].Address + (ulong)segments[first].Data.Length;
            while (next < segments.Count && segments[next].Address == end)
                end += (ulong)segments[next++].Data.Length;
            var content = new byte[(int)(end - segments[first].Address)];
            var offset = 0;
            for (var i = first; i < next; i++)
            {
                segments[i].Data.CopyTo(content, offset);
                offset += segments[i].Data.Length;
            }
            regions.Add(new Segment(segments[first].Address, content));
            first = next;
        }
        return regions;
    }

    private static List<Segment> ReadBin(Options options)
    {
        using var file = File.OpenRead(options.Input);
        if (file.Length is 0 or > Program.MaxImageSize ||
            (ulong)file.Length + options.Base > Program.AddressLimit)
            throw new ArgumentException("BIN is empty, exceeds 16 MiB or overflows the address range.");
        var data = new byte[(int)file.Length];
        file.ReadExactly(data);
        if (file.ReadByte() != -1)
            throw new ArgumentException("BIN changed while reading.");
        return [new Segment(options.Base, data)];
    }

    private static List<Segment> ReadHex(string path)
    {
        var segments = new List<Segment>();
        ulong upper = 0;
        var segmented = false;
        var eof = false;
        var loaded = 0;
        using var file = File.OpenRead(path);
        CheckInputSize(file);
        using var reader = new StreamReader(file, Encoding.ASCII, false);
        // A HEX record has at most 521 characters. Bound each line before decoding.
        while (ReadHexLine(reader) is { } line)
        {
            line = line.Trim();
            if (line.Length == 0)
                continue;
            if (eof)
                throw new ArgumentException("Intel HEX contains records after EOF.");
            if (line[0] != ':' || line.Length < 11 || line.Length % 2 != 1 ||
                !line.AsSpan(1).ToString().All(Uri.IsHexDigit))
                throw new ArgumentException("Invalid Intel HEX record.");
            var record = Convert.FromHexString(line[1..]);
            if (record.Length != record[0] + 5 || record.Sum(b => (int)b) % 256 != 0)
                throw new ArgumentException("Intel HEX length or checksum is invalid.");
            var count = record[0];
            var address = BinaryPrimitives.ReadUInt16BigEndian(record.AsSpan(1, 2));
            var type = record[3];
            var data = record.AsSpan(4, count);
            if (type != 0 && address != 0)
                throw new ArgumentException("Intel HEX control record address must be zero.");
            switch (type)
            {
                case 0:
                    var physical = upper + address;
                    var leading = segmented ? Math.Min(count, 0x10000 - address) : count;
                    if (physical + (ulong)leading > Program.AddressLimit)
                        throw new ArgumentException("Intel HEX data overflows 32 bits.");
                    loaded = checked(loaded + count);
                    if (loaded > Program.MaxImageSize)
                        throw new ArgumentException("Loaded image exceeds 16 MiB.");
                    if (leading != 0)
                        segments.Add(new Segment(physical, data[..leading].ToArray()));
                    if (leading < count)
                        segments.Add(new Segment(upper, data[leading..].ToArray()));
                    break;
                case 1 when count == 0:
                    eof = true;
                    break;
                case 2 when count == 2:
                    upper = (ulong)BinaryPrimitives.ReadUInt16BigEndian(data) << 4;
                    segmented = true;
                    break;
                case 4 when count == 2:
                    upper = (ulong)BinaryPrimitives.ReadUInt16BigEndian(data) << 16;
                    segmented = false;
                    break;
                case 3 or 5 when count == 4:
                    // Start-address records are entry points, not image mapping bases.
                    break;
                default:
                    throw new ArgumentException("Unsupported Intel HEX type or invalid record length.");
            }
        }
        if (!eof)
            throw new ArgumentException("Intel HEX EOF record is required.");
        return segments;
    }

    private static string? ReadHexLine(StreamReader reader)
    {
        var line = new StringBuilder();
        int value;
        while ((value = reader.Read()) != -1 && value != '\n')
        {
            if (line.Length >= 1024)
                throw new ArgumentException("Intel HEX line is too long.");
            line.Append((char)value);
        }
        return value == -1 && line.Length == 0 ? null : line.ToString();
    }

    private static List<Segment> ReadElf(string path)
    {
        using var file = File.OpenRead(path);
        CheckInputSize(file);
        var ident = ReadAt(file, 0, 16);
        if (!ident.AsSpan(0, 4).SequenceEqual(new byte[] { 0x7f, (byte)'E', (byte)'L', (byte)'F' }) ||
            ident[4] is not (1 or 2) || ident[5] != 1 || ident[6] != 1)
            throw new ArgumentException("Input must be little-endian ELF32 or ELF64.");
        var is64 = ident[4] == 2;
        var headerSize = is64 ? 64 : 52;
        var header = ReadAt(file, 0, headerSize);
        if (U16(header, 16) != 2 || U32(header, 20) != 1 ||
            U16(header, is64 ? 52 : 40) != headerSize)
            throw new ArgumentException("ELF must have a valid ET_EXEC header.");
        var phOffset = is64 ? U64(header, 32) : U32(header, 28);
        var phSize = U16(header, is64 ? 54 : 42);
        var phCount = U16(header, is64 ? 56 : 44);
        if (phCount is 0 or ushort.MaxValue || phSize != (is64 ? 56 : 32) ||
            phOffset < (ulong)headerSize)
            throw new ArgumentException("Invalid ELF program header table; extended counts are unsupported.");
        CheckBounds(file, phOffset, (ulong)phSize * phCount);
        var segments = new List<Segment>();
        ulong loaded = 0;
        for (var i = 0; i < phCount; i++)
        {
            var ph = ReadAt(file, phOffset + (ulong)i * phSize, phSize);
            if (U32(ph, 0) != 1)
                continue;
            var offset = is64 ? U64(ph, 8) : U32(ph, 4);
            var address = is64 ? U64(ph, 24) : U32(ph, 12);
            var filesz = is64 ? U64(ph, 32) : U32(ph, 16);
            var memsz = is64 ? U64(ph, 40) : U32(ph, 20);
            CheckBounds(file, offset, filesz);
            if (filesz > memsz)
                throw new ArgumentException("ELF PT_LOAD filesz exceeds memsz.");
            if (filesz == 0)
                continue;
            if (address >= Program.AddressLimit || filesz > Program.AddressLimit - address)
                throw new ArgumentException("ELF physical loaded range overflows 32 bits.");
            if (filesz > Program.MaxImageSize || loaded + filesz > Program.MaxImageSize)
                throw new ArgumentException("ELF loaded image exceeds 16 MiB.");
            loaded += filesz;
            segments.Add(new Segment(address, ReadAt(file, offset, (int)filesz)));
        }
        return segments;
    }

    private static void CheckBounds(FileStream file, ulong offset, ulong count)
    {
        var length = (ulong)file.Length;
        if (offset > length || count > length - offset)
            throw new ArgumentException("ELF offset or length exceeds the input file.");
    }

    private static void CheckInputSize(FileStream file)
    {
        if (file.Length > Program.MaxImageSize)
            throw new ArgumentException("Input file exceeds 16 MiB.");
    }

    private static byte[] ReadAt(FileStream file, ulong offset, int count)
    {
        CheckBounds(file, offset, (ulong)count);
        file.Position = (long)offset;
        var bytes = new byte[count];
        file.ReadExactly(bytes);
        return bytes;
    }

    private static ushort U16(byte[] data, int offset) =>
        BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(offset, 2));
    private static uint U32(byte[] data, int offset) =>
        BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(offset, 4));
    private static ulong U64(byte[] data, int offset) =>
        BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(offset, 8));
}

internal static class MasterKeyReader
{
    internal static byte[] Read(string path)
    {
        using var file = File.OpenRead(path);
        if (file.Length > 16 * 1024)
            throw new ArgumentException("Master-key PEM is too large.");
        var data = new byte[(int)file.Length];
        try
        {
            file.ReadExactly(data);
            if (file.ReadByte() != -1 || data.Any(b => b > 0x7f))
                throw new ArgumentException("Master-key PEM must be bounded ASCII text.");
            using var reader = new StringReader(Encoding.ASCII.GetString(data));
            var lines = new List<string>();
            while (reader.ReadLine() is { } line)
            {
                lines.Add(line);
                if (lines.Count > 3)
                    throw new ArgumentException("Master-key PEM must use canonical base64 lines.");
            }
            if (lines.Count != 3 || lines[0] != "-----BEGIN SUF2 AES-256 MASTER KEY-----" ||
                lines[2] != "-----END SUF2 AES-256 MASTER KEY-----")
                throw new ArgumentException("Expected a SUF2 AES-256 MASTER KEY PEM bundle.");
            var payload = Convert.FromBase64String(lines[1]);
            try
            {
                if (lines[1].Length > 64 || Convert.ToBase64String(payload) != lines[1] ||
                    payload.Length != 41 || !payload.AsSpan(0, 8).SequenceEqual("SUF2KMR1"u8))
                    throw new ArgumentException("Invalid canonical SUF2 master-key bundle.");
                if ((payload[8] & ~1) != 0 || !payload.AsSpan(9).ContainsAnyExcept((byte)0))
                    throw new ArgumentException("Master-key flags are unsupported or the key is all zero.");
                return payload.AsSpan(9).ToArray();
            }
            finally
            {
                CryptographicOperations.ZeroMemory(payload);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(data);
        }
    }
}

internal static class PackageWriter
{
    private static readonly BigInteger Order = new(
        Convert.FromHexString("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"),
        isUnsigned: true, isBigEndian: true);

    internal static byte[] Manifest(IReadOnlyList<Segment> image, Options options, ECDsa key)
    {
        if (image.Count == 0 || options.KeyId == 0)
            throw new ArgumentException("A manifest needs regions and a nonzero signing-key ID.");
        var manifest = new byte[checked(120 + 40 * image.Count)];
        "SUF2"u8.CopyTo(manifest);
        Options.Name(options.Product, 12, "Product name").CopyTo(manifest, 4);
        Put(manifest, 16, options.KeyId);
        Put(manifest, 20, (uint)image.Count);
        BinaryPrimitives.WriteUInt64LittleEndian(manifest.AsSpan(24, 8), options.Timestamp);
        Options.Name(options.Creator, 15, "Creator").CopyTo(manifest, 32);
        Put(manifest, 48, options.SecurityVersion);
        Put(manifest, 52, options.Family);
        for (var index = 0; index < image.Count; index++)
        {
            var region = image[index];
            var offset = 56 + 40 * index;
            Put(manifest, offset, checked((uint)region.Address));
            Put(manifest, offset + 4, (uint)region.Data.Length);
            SHA256.HashData(region.Data).CopyTo(manifest, offset + 8);
        }
        var signed = new byte[manifest.Length - 64 + 21];
        "SUF2-REGION-MANIFEST\0"u8.CopyTo(signed);
        manifest.AsSpan(0, manifest.Length - 64).CopyTo(signed.AsSpan(21));
        var signature = key.SignData(signed, HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        if (signature.Length != 64)
            throw new CryptographicException();
        var r = new BigInteger(signature.AsSpan(0, 32), isUnsigned: true, isBigEndian: true);
        var s = new BigInteger(signature.AsSpan(32, 32), isUnsigned: true, isBigEndian: true);
        if (r <= 0 || r >= Order || s <= 0 || s >= Order)
            throw new CryptographicException();
        if (s > Order / 2)
        {
            var lowS = (Order - s).ToByteArray(isUnsigned: true, isBigEndian: true);
            signature.AsSpan(32, 32).Clear();
            lowS.CopyTo(signature, 64 - lowS.Length);
        }
        signature.CopyTo(manifest, manifest.Length - 64);
        return manifest;
    }

    internal static void Write(Options options, IReadOnlyList<Segment> image, byte[] manifest,
        byte[]? masterKey = null)
    {
        if (!Enum.IsDefined(options.Encrypt))
            throw new ArgumentException("Unsupported encryption mode.");
        if (options.Encrypt == EncryptionMode.None && (masterKey is not null || options.MasterKeyId.HasValue))
            throw new ArgumentException("Master-key options require encryption.");
        if (options.Encrypt != EncryptionMode.None &&
            (masterKey is not { Length: 32 } || !masterKey.Any(b => b != 0) ||
             options.MasterKeyId is null or 0))
            throw new ArgumentException("Encryption needs a nonzero master key and master-key ID.");
        var count = checked((uint)((manifest.Length + 431) / 432 +
            image.Sum(region => (region.Data.Length + 255) / 256)));
        var salt = new byte[16];
        byte[]? packageKey = null;
        try
        {
            if (masterKey is not null)
            {
                RandomNumberGenerator.Fill(salt);
                packageKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, 32, salt,
                    "SUF2-PACKAGE-AEAD-v1"u8.ToArray());
            }
            using var aes = packageKey is null ? null : new AesGcm(packageKey, 16);
            using var output = new FileStream(options.Output, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            try
            {
                var block = new byte[512];
                var nonce = new byte[12];
                var aad = new byte[68];
                "SUF2-PACKAGE-BLOCK-AEAD\0"u8.CopyTo(aad);
                uint number = 0;
                void WriteBlock(uint flags, uint target, ReadOnlySpan<byte> content)
                {
                    Array.Clear(block);
                    var useful = (uint)content.Length;
                    var encrypted = aes is not null && (options.Encrypt == EncryptionMode.All || flags == 8);
                    var masterId = encrypted ? options.MasterKeyId.GetValueOrDefault() : 0;
                    if (encrypted)
                        flags++;
                    Put(block, 0, 0x32465553);
                    Put(block, 4, 0x9E5D5157);
                    Put(block, 8, 0x2001);
                    Put(block, 12, target);
                    Put(block, 16, 4 * ((44 + useful + 3) / 4));
                    Put(block, 20, number);
                    Put(block, 24, count);
                    Put(block, 28, options.Family);
                    Put(block, 32, useful);
                    Put(block, 36, flags);
                    Put(block, 40, masterId);
                    if (encrypted && aes is not null)
                    {
                        salt.CopyTo(block, 44);
                        Put(aad, 24, options.Family);
                        Put(aad, 28, flags);
                        Put(aad, 32, masterId);
                        Put(aad, 36, count);
                        Put(aad, 40, number);
                        Put(aad, 44, target);
                        Put(aad, 48, useful);
                        salt.CopyTo(aad, 52);
                        Put(nonce, 0, number);
                        aes.Encrypt(nonce, content, block.AsSpan(76, content.Length),
                            block.AsSpan(60, 16), aad);
                    }
                    else
                        content.CopyTo(block.AsSpan(76));
                    Put(block, 508, 0x0AB16F30);
                    output.Write(block);
                    number++;
                }
                for (var offset = 0; offset < manifest.Length; offset += 432)
                    WriteBlock(10, (uint)offset, manifest.AsSpan(offset, Math.Min(432, manifest.Length - offset)));
                foreach (var region in image)
                    for (var offset = 0; offset < region.Data.Length; offset += 256)
                        WriteBlock(8, checked((uint)(region.Address + (ulong)offset)),
                            region.Data.AsSpan(offset, Math.Min(256, region.Data.Length - offset)));
                output.Flush(flushToDisk: true);
            }
            catch
            {
                output.Dispose();
                try { File.Delete(options.Output); }
                catch (Exception cleanup) when (cleanup is IOException or UnauthorizedAccessException)
                {
                    Console.Error.WriteLine("Error: Cannot remove partial output; delete it before retrying.");
                }
                throw;
            }
        }
        finally
        {
            if (packageKey is not null)
                CryptographicOperations.ZeroMemory(packageKey);
        }
    }

    private static void Put(byte[] bytes, int offset, uint value) =>
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(offset, 4), value);

}

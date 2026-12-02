using System.Globalization;
using Suf2.Input;
using Suf2.Output;

namespace Suf2.Cli;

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
        ManifestBuilder.Name(product, 12, "Product name");
        var keyId = (uint)Number(Required("--key-id"), uint.MaxValue, "signing-key ID");
        if (keyId == 0)
            throw new ArgumentException("Signing-key ID must be nonzero.");
        var family = (uint)Number(Required("--family"), uint.MaxValue, "family");
        var securityVersion = (uint)Number(values.GetValueOrDefault("--security-version", "0"),
            uint.MaxValue, "security version");
        var timestamp = Number(values.GetValueOrDefault("--timestamp", "0"), ulong.MaxValue, "timestamp");
        var creator = values.GetValueOrDefault("--creator", "");
        ManifestBuilder.Name(creator, 15, "Creator");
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
            ? Number(endText, ImageLimits.AddressLimit, "end") : null;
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

    internal ManifestMetadata ToMetadata() =>
        new(Product, Creator, KeyId, Timestamp, SecurityVersion, Family);

    internal PackageSettings ToPackageSettings() => new(Output, Family, Encrypt, MasterKeyId);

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

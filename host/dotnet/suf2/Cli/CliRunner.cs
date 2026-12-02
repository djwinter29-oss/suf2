using System.Security.Cryptography;
using Suf2.Input;
using Suf2.Keys;
using Suf2.Output;

namespace Suf2.Cli;

internal static class CliRunner
{
    internal static int Run(string[] args)
    {
        byte[]? masterKey = null;
        try
        {
            if (args.Length == 0 ||
                args.Length == 1 && args[0] is "--help" or "-h" ||
                args.Length == 2 && args[0] is "pack" or "keygen" && args[1] is "--help" or "-h")
            {
                Console.WriteLine(HelpText.Text);
                return 0;
            }
            if (args[0] == "keygen")
            {
                var keygen = KeygenOptions.Parse(args[1..]);
                KeyGenerator.Run(keygen.Output, keygen.SigningOnly, keygen.MasterOnly);
                Console.WriteLine("Created local key material. Never use it in production.");
                return 0;
            }
            var options = Options.Parse(args);
            var image = ImageReader.Read(options.Input, options.Base, options.End, options.Fill);
            using var key = SigningKeyReader.Read(options.Key);
            if (options.MasterKey is not null)
                masterKey = MasterKeyReader.Read(options.MasterKey);
            var manifest = ManifestBuilder.Build(image, options.ToMetadata(), key);
            Suf2PackageWriter.Write(options.ToPackageSettings(), image, manifest, masterKey);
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
}

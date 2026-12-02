// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
namespace Suf2.Cli.Pack;

internal static class PackCommand
{
    internal static void Run(string[] args)
    {
        var options = PackOptions.Parse(args);
        var image = FirmwareImageReader.Load(options.Input, options.Base, options.End, options.Fill);
        using var key = Suf2KeyReader.LoadSigningKey(options.Key);
        Suf2MasterKey? masterKey = null;
        try
        {
            if (options.MasterKey is not null)
                masterKey = Suf2KeyReader.LoadMasterKey(options.MasterKey);
            var packOptions = new Suf2PackOptions(image, options.Product, options.KeyId,
                options.Family, key)
            {
                SecurityVersion = options.SecurityVersion,
                Timestamp = options.Timestamp,
                Creator = options.Creator,
                Encryption = options.Encrypt,
                MasterKey = masterKey,
                MasterKeyId = options.MasterKeyId
            };
            Suf2Packer.WriteExclusive(options.Output, packOptions);
            Console.WriteLine($"Created signed package: {image.Sum(region => region.Data.Length)} " +
                $"image bytes in {image.Count} region(s); encryption: {options.Encrypt.ToString().ToLowerInvariant()}.");
        }
        finally
        {
            masterKey?.Dispose();
        }
    }
}

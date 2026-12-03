// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Security.Cryptography;

namespace Suf2.App.Cli.Keygen;

internal static class KeyGenerator
{
    internal static void Run(string output, KeyGenerationMode mode)
    {
        var plan = mode switch
        {
            KeyGenerationMode.All => (Signing: true, Master: true),
            KeyGenerationMode.SigningOnly => (Signing: true, Master: false),
            KeyGenerationMode.MasterOnly => (Signing: false, Master: true),
            _ => throw new ArgumentOutOfRangeException(nameof(mode))
        };

        var names = new List<string>();
        if (plan.Signing)
            names.AddRange(["signing-private.pem", "signing-public.pem"]);
        if (plan.Master)
            names.Add("master-key.pem");
        if (names.Any(name => Path.Exists(Path.Combine(output, name))))
            throw new ArgumentException("Output files already exist; refusing to overwrite keys.");

        KeyOutputDirectorySecurity.Prepare(output);
        var material = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        var created = new List<string>();
        try
        {
            if (plan.Signing)
                AddSigningKeys(material);
            if (plan.Master)
                AddMasterKey(material);
            WriteExclusive(output, names, material, created);
        }
        catch
        {
            RemoveIncomplete(created);
            throw;
        }
        finally
        {
            foreach (var value in material.Values)
                CryptographicOperations.ZeroMemory(value);
        }
    }

    private static void AddSigningKeys(Dictionary<string, byte[]> material)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var privateDer = key.ExportPkcs8PrivateKey();
        try
        {
            material.Add("signing-private.pem", PemEncoding.WriteUtf8("PRIVATE KEY"u8, privateDer));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privateDer);
        }
        material.Add("signing-public.pem",
            PemEncoding.WriteUtf8("PUBLIC KEY"u8, key.ExportSubjectPublicKeyInfo()));
    }

    private static void AddMasterKey(Dictionary<string, byte[]> material)
    {
        var payload = new byte[41];
        "SUF2KMR1"u8.CopyTo(payload);
        payload[8] = 1; // Test-only master-key marker.
        try
        {
            do
            {
                RandomNumberGenerator.Fill(payload.AsSpan(9));
            } while (payload.AsSpan(9).IndexOfAnyExcept((byte)0) < 0);
            material.Add("master-key.pem", PemEncoding.WriteUtf8("SUF2 AES-256 MASTER KEY"u8, payload));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    private static void WriteExclusive(string output, List<string> names,
        Dictionary<string, byte[]> material, List<string> created)
    {
        foreach (var name in names)
        {
            var path = Path.Combine(output, name);
            var options = new FileStreamOptions
            {
                Mode = FileMode.CreateNew,
                Access = FileAccess.Write,
                Share = FileShare.None
            };
            if (!OperatingSystem.IsWindows())
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            using var stream = new FileStream(path, options);
            created.Add(path);
            stream.Write(material[name]);
            stream.WriteByte((byte)'\n');
        }
    }

    private static void RemoveIncomplete(List<string> created)
    {
        foreach (var path in created)
        {
            try
            {
                File.Delete(path);
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"Error: Cannot remove incomplete key '{path}': {error.Message}");
            }
        }
    }
}

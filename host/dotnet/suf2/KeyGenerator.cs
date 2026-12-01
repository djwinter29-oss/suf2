// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Security.Cryptography;

namespace Suf2;

internal static class KeyGenerator
{
    internal static void Run(string[] args)
    {
        string? output = null;
        var flags = new HashSet<string>(StringComparer.Ordinal);
        for (var i = 0; i < args.Length;)
        {
            var option = args[i];
            if (option == "--output" && output is null)
            {
                if (i + 1 == args.Length || args[i + 1].StartsWith("--", StringComparison.Ordinal))
                    throw new ArgumentException("Unknown, duplicate or incomplete option; use --help.");
                output = args[i + 1];
                i += 2;
            }
            else if (option is "--signing-only" or "--master-only" && flags.Add(option))
                i++;
            else
                throw new ArgumentException("Unknown, duplicate or incomplete option; use --help.");
        }
        if (string.IsNullOrEmpty(output))
            throw new ArgumentException("Missing --output.");
        if (flags.Count > 1)
            throw new ArgumentException("Use only one of --signing-only and --master-only.");
        var names = new List<string>();
        if (!flags.Contains("--master-only"))
            names.AddRange(["signing-private.pem", "signing-public.pem"]);
        if (!flags.Contains("--signing-only"))
            names.Add("master-key.pem");
        if (names.Any(name => Path.Exists(Path.Combine(output, name))))
            throw new ArgumentException("Output files already exist; refusing to overwrite keys.");

        if (OperatingSystem.IsWindows())
            Directory.CreateDirectory(output);
        else
        {
            Directory.CreateDirectory(output,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            var shared = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
                | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
            if ((File.GetUnixFileMode(output) & shared) != 0)
                throw new ArgumentException("Output directory must not allow group or other access.");
        }
        var material = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        var created = new List<string>();
        try
        {
            if (!flags.Contains("--master-only"))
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
            if (!flags.Contains("--signing-only"))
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
        catch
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
            throw;
        }
        finally
        {
            foreach (var value in material.Values)
                CryptographicOperations.ZeroMemory(value);
        }
    }
}

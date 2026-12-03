// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;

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

        PrepareOutputDirectory(output);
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

    private static void PrepareOutputDirectory(string output)
    {
        if (OperatingSystem.IsWindows())
        {
            PrepareWindowsOutputDirectory(output);
            return;
        }
        Directory.CreateDirectory(output,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var shared = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
            | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
        if ((File.GetUnixFileMode(output) & shared) != 0)
            throw new ArgumentException("Output directory must not allow group or other access.");
    }

    [SupportedOSPlatform("windows")]
    private static void PrepareWindowsOutputDirectory(string output)
    {
        var currentUser = WindowsIdentity.GetCurrent().User
            ?? throw new UnauthorizedAccessException("Could not determine the current Windows user.");
        var trustedUsers = new[]
        {
            currentUser,
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null)
        };
        var trustedSet = new HashSet<SecurityIdentifier>(trustedUsers);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(currentUser);
        foreach (var user in trustedUsers)
        {
            security.AddAccessRule(new FileSystemAccessRule(user, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
        }

        var directory = security.CreateDirectory(output);
        var access = directory.GetAccessControl(AccessControlSections.Access);
        foreach (FileSystemAccessRule rule in access.GetAccessRules(
                     includeExplicit: true, includeInherited: true, targetType: typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType == AccessControlType.Allow &&
                rule.FileSystemRights != 0 &&
                (rule.IdentityReference is not SecurityIdentifier sid || !trustedSet.Contains(sid)))
            {
                throw new ArgumentException(
                    "Output directory must not allow access to accounts other than the current user, SYSTEM, or Administrators.");
            }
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

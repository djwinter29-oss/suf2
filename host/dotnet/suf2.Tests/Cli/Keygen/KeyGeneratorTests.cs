// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2026 Ji Dong
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Suf2.Cli.Keygen;
using Suf2.Keys;
using Xunit;

namespace Suf2.Tests.Cli.Keygen;

public sealed class KeyGeneratorTests
{
    [Fact]
    public void Generated_keys_round_trip_and_are_never_overwritten()
    {
        var directory = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        try
        {
            KeyGenerator.Run(directory, false, false);
            using var signing = SigningKeyReader.Read(Path.Combine(directory, "signing-private.pem"));
            var master = MasterKeyReader.Read(Path.Combine(directory, "master-key.pem"));
            Assert.Equal(32, master.Length);
            if (!OperatingSystem.IsWindows())
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite,
                    File.GetUnixFileMode(Path.Combine(directory, "master-key.pem")));
            Assert.Throws<ArgumentException>(() => KeyGenerator.Run(directory, false, false));
        }
        finally
        {
            if (Directory.Exists(directory))
                Directory.Delete(directory, true);
        }
    }

    [Fact]
    public void Generated_windows_key_files_allow_only_trusted_accounts()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var directory = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        try
        {
            KeyGenerator.Run(directory, false, false);

            var currentUser = WindowsIdentity.GetCurrent().User!;
            var trustedUsers = new HashSet<SecurityIdentifier>
            {
                currentUser,
                new(WellKnownSidType.LocalSystemSid, null),
                new(WellKnownSidType.BuiltinAdministratorsSid, null)
            };
            AssertTrustedAccessRules(new DirectoryInfo(directory).GetAccessControl(), trustedUsers);
            foreach (var name in new[] { "signing-private.pem", "master-key.pem" })
                AssertTrustedAccessRules(new FileInfo(Path.Combine(directory, name)).GetAccessControl(),
                    trustedUsers);
        }
        finally
        {
            if (Directory.Exists(directory))
                Directory.Delete(directory, true);
        }
    }

    [Fact]
    public void Existing_windows_output_directory_rejects_access_for_other_accounts()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var directory = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        Directory.CreateDirectory(directory);
        try
        {
            var directoryInfo = new DirectoryInfo(directory);
            var security = directoryInfo.GetAccessControl();
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                FileSystemRights.ReadAndExecute,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            directoryInfo.SetAccessControl(security);

            Assert.Throws<ArgumentException>(() => KeyGenerator.Run(directory, true, false));
            Assert.Empty(Directory.GetFiles(directory));
        }
        finally
        {
            Directory.Delete(directory, true);
        }
    }

    [SupportedOSPlatform("windows")]
    private static void AssertTrustedAccessRules(FileSystemSecurity security,
        HashSet<SecurityIdentifier> trustedUsers)
    {
        foreach (FileSystemAccessRule rule in security.GetAccessRules(
                     includeExplicit: true, includeInherited: true, targetType: typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType == AccessControlType.Allow && rule.FileSystemRights != 0)
                Assert.Contains((SecurityIdentifier)rule.IdentityReference, trustedUsers);
        }
    }
}
